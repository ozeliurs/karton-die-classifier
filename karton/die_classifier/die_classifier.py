import hashlib
import json
import re
import subprocess
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from karton.core import Config, Karton, Task
from karton.core.backend import KartonBackend
from karton.core.resource import ResourceBase

from .__version__ import __version__


MIB = 1024 * 1024
SCAN_CACHE_TTL = 24 * 60 * 60
SIGNATURE_TYPES = {
    "archive",
    "compiler",
    "format",
    "installer",
    "language",
    "library",
    "overlay",
    "packer",
    "protector",
    "sfx",
}


def _tag_value(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\s_\[\](),/#><*\-]+", "_", value.lower()).strip("_")


class DieClassifier(Karton):
    """Scan samples with Detect It Easy."""

    identity = "karton.die-classifier"
    version = __version__
    filters = [
        {"type": "sample", "stage": "recognized"},
        {"type": "sample", "kind": "raw"},
    ]

    def __init__(
        self,
        config: Config | None = None,
        identity: str | None = None,
        backend: KartonBackend | None = None,
    ) -> None:
        super().__init__(config=config, identity=identity, backend=backend)
        self.scan_timeout = self.config.getint("die", "scan_timeout", fallback=60)
        max_size_mib = self.config.getint("die", "max_file_size_mib", fallback=50)
        if self.scan_timeout <= 0 or max_size_mib <= 0:
            raise ValueError("[die] scan_timeout and max_file_size_mib must be positive")
        self.max_file_size = max_size_mib * MIB

    def _format_sign(self, entry: dict) -> str:
        name = _tag_value(entry.get("name"))
        if not name or name == "unknown":
            return ""

        version = entry.get("version")
        if isinstance(version, str):
            version = re.split(r"\bbuild\b", version, maxsplit=1, flags=re.I)[0]

        details = entry.get("info") or entry.get("options")
        if "zip" in name:
            if isinstance(details, str) and "encrypted" in details.lower():
                details = "encrypted"
            else:
                details = ""

        return "_".join(filter(None, (name, _tag_value(version), _tag_value(details))))

    def _read_json(self, sample_path: str, flag: str) -> dict | None:
        try:
            output = subprocess.check_output(
                ["diec", "-j", flag, "--", sample_path], timeout=self.scan_timeout
            )
        except subprocess.TimeoutExpired:
            self.log.warning("DiE (%s) timed out after %d seconds", flag, self.scan_timeout)
            return None
        except (OSError, subprocess.CalledProcessError) as error:
            self.log.warning("DiE (%s) failed: %s", flag, error)
            return None

        try:
            result = json.loads(output)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            self.log.warning("Invalid DiE JSON (%s): %s", flag, error)
            return None
        if not isinstance(result, dict):
            self.log.warning("Expected a JSON object from DiE (%s)", flag)
            return None
        return result

    def process_sample(self, sample_path: str) -> list[str] | None:
        """Return MWDB tags for a scan, or None if it failed without usable results."""
        # Verbose signature output includes language detections.
        scan = self._read_json(sample_path, "-b")
        if scan is None:
            return None

        tags = []
        detects = scan.get("detects")
        if isinstance(detects, list):
            for group in detects:
                if not isinstance(group, dict):
                    continue
                file_format = _tag_value(group.get("filetype"))
                if file_format and file_format != "unknown":
                    tags.append(f"die:format_{file_format}")

                # Older DiE versions put signatures directly in "detects".
                values = group.get("values", [group])
                if not isinstance(values, list):
                    continue
                for entry in values:
                    if not isinstance(entry, dict):
                        continue
                    kind = _tag_value(entry.get("type"))
                    if kind in SIGNATURE_TYPES:
                        signature = self._format_sign(entry)
                        if signature:
                            tags.append(f"die:{kind}_{signature}")

        # DiE emits file metadata separately; -i replaces the signature output.
        metadata = self._read_json(sample_path, "-i")
        data = (metadata or {}).get("data")
        info = data.get("Info") if isinstance(data, dict) else None
        if isinstance(info, dict):
            for field, kind in (("File type", "format"), ("Architecture", "architecture")):
                value = _tag_value(info.get(field))
                if value and value != "unknown":
                    tags.append(f"die:{kind}_{value}")

        if tags or metadata is not None:
            return list(dict.fromkeys(tags))
        return None

    def _download_sample(self, sample: ResourceBase, path: Path) -> str | None:
        """Store the sample and return its digest, or None if it exceeds the limit."""
        digest = hashlib.sha256()
        remaining = self.max_file_size
        with (
            closing(self.backend.get_object(sample.bucket, sample.uid)) as source,
            path.open("wb") as target,
        ):
            while chunk := source.read(min(MIB, remaining + 1)):
                remaining -= len(chunk)
                if remaining < 0:
                    return None
                digest.update(chunk)
                target.write(chunk)
        return digest.hexdigest()

    def process(self, task: Task) -> None:
        if task.headers.get("type") != "sample":
            return

        sample = task.get_resource("sample")
        sha256 = sample.sha256
        size = sample.size
        if isinstance(size, int) and size > self.max_file_size:
            self.log.info("Skipping sample %s: reported size exceeds the scan limit", sha256)
            return

        redis = self.backend.redis
        key_prefix = f"{self.identity}:scan:{task.root_uid}:"
        resource_id = f"{sample.bucket}/{sample.uid}"
        if isinstance(sha256, str) and redis.get(key_prefix + sha256) == resource_id:
            self.log.info("Skipping duplicate sample %s in this analysis", sha256)
            return

        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample"
            digest = self._download_sample(sample, path)
            if digest is None:
                self.log.info("Skipping sample %s: file exceeds the scan limit", sha256)
                return

            key = key_prefix + digest
            # Lock only after downloading so the lease covers the two scans and publish.
            with redis.lock(
                f"{key}:lock", timeout=2 * self.scan_timeout + 60, raise_on_release_error=False
            ):
                if redis.exists(key):
                    self.log.info("Skipping duplicate sample %s in this analysis", digest)
                    return

                self.log.info("Processing sample %s", digest)
                tags = self.process_sample(str(path))
                if tags is None:
                    return
                if not tags:
                    self.log.info("Could not match signatures")
                elif not self.send_task(
                    Task(
                        headers={"type": "sample", "stage": "analyzed"},
                        payload={"sample": sample, "tags": tags},
                    )
                ):
                    return
                redis.set(key, resource_id, ex=SCAN_CACHE_TTL)

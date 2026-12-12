import json
import re
import subprocess

from karton.core import Karton, Task

from .__version__ import __version__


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
        output = subprocess.check_output(["diec", "-j", flag, "--", sample_path])
        try:
            result = json.loads(output)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            self.log.warning("Invalid DiE JSON (%s): %s", flag, error)
            return None
        if not isinstance(result, dict):
            self.log.warning("Expected a JSON object from DiE (%s)", flag)
            return None
        return result

    def process_sample(self, sample_path: str) -> list[str]:
        """Return deduplicated MWDB tags for a local sample."""
        # Verbose signature output includes language detections.
        scan = self._read_json(sample_path, "-b")
        if scan is None:
            return []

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
        try:
            metadata = self._read_json(sample_path, "-i")
        except subprocess.CalledProcessError as error:
            self.log.warning("Could not read DiE file metadata: %s", error)
            metadata = None

        data = (metadata or {}).get("data")
        info = data.get("Info") if isinstance(data, dict) else None
        if isinstance(info, dict):
            for field, kind in (("File type", "format"), ("Architecture", "architecture")):
                value = _tag_value(info.get(field))
                if value and value != "unknown":
                    tags.append(f"die:{kind}_{value}")

        return list(dict.fromkeys(tags))

    def process(self, task: Task) -> None:
        if task.headers.get("type") != "sample":
            return

        sample = task.get_resource("sample")
        self.log.info("Processing sample %s", sample.sha256)
        with sample.download_temporary_file() as sample_file:
            tags = self.process_sample(sample_file.name)

        if not tags:
            self.log.info("Could not match signatures")
            return

        self.send_task(
            Task(
                headers={"type": "sample", "stage": "analyzed"},
                payload={"sample": sample, "tags": tags},
            )
        )

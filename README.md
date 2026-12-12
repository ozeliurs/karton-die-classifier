# Detect It Easy classifier for Karton

`karton.die-classifier` scans samples with [Detect It Easy (DiE)](https://github.com/horsicq/Detect-It-Easy)
and returns tags for [MWDB](https://github.com/CERT-Polska/mwdb-core).
It uses Karton Core 5.9.1 and is tested with DiE 4.0.0.

## Karton tasks

The worker consumes `type: sample` tasks with either `stage: recognized` or `kind: raw`.
When it finds tags, it sends a `type: sample`, `stage: analyzed` task with the original
`sample` resource and a `tags` list in the payload.

Both inputs remain active, so samples are still scanned if no recognizer runs
or recognizes them. Workers use the existing Karton Redis connection to
deduplicate successful scans of the same bytes within one analysis for 24
hours. A failed scan with no usable result can be tried again by a later task.

Tags follow the `die:<category>_<value>` convention. Examples include:

| Category | Example |
| --- | --- |
| File format | `die:format_elf64` |
| Architecture | `die:architecture_amd64` |
| Compiler | `die:compiler_gcc_13.3.0` |
| Language | `die:language_c` |
| Packer | `die:packer_upx` |
| Protector | `die:protector_themida` |

Archive, installer, library, overlay and SFX signatures retain their existing
tag prefixes. Signature tags include version and details when DiE provides them.
Multiple signatures in the same category are retained, and duplicate tags are removed.

## Scan limits

The worker accepts the following settings in `karton.ini`. Both must be positive
integers; the values below are the defaults.

```ini
[die]
scan_timeout = 60
max_file_size_mib = 50
```

`scan_timeout` is in seconds and applies separately to the signature and file
metadata subprocesses. If the signature scan fails, the worker logs a warning
and sends no result. If only file metadata fails, any signature tags are still
sent. `max_file_size_mib` is in MiB (1,048,576 bytes each). Samples above the
limit are skipped even when their reported size is missing or inaccurate.

You can also set `KARTON_DIE_SCAN_TIMEOUT` and `KARTON_DIE_MAX_FILE_SIZE_MIB`
in the worker's environment.

## Run with Docker

The `linux/amd64` image includes DiE and its signature database. Use your Karton
configuration with `[redis]` and `[s3]` settings reachable from the container.
The worker runs as UID and GID `10001`; the mounted configuration must be
readable by that user or group.

```bash
docker run --rm --platform linux/amd64 \
  -v /path/to/karton.ini:/etc/karton/karton.ini:ro \
  ghcr.io/ozeliurs/karton-die-classifier:latest \
  --config-file /etc/karton/karton.ini
```

GitHub Actions builds and tests the image on pull requests. Successful builds
from `main`, `master`, and version tags are published to GHCR.
To build locally, run `docker build --platform linux/amd64 -t karton-die-classifier .`.

## Install and test locally

Use Python 3.10 or newer and install `diec` from the
[DiE 4.0.0 release](https://github.com/horsicq/DIE-engine/releases/tag/4.0.0).
For example, on Ubuntu 24.04 x86-64, download `die_4.0.0_noble_amd64.deb`
and run `sudo apt install python3-venv ./die_4.0.0_noble_amd64.deb`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
diec --version
karton-die-classifier --config-file /path/to/karton.ini
```

To run the tests, use `python -m unittest discover -s tests -v`. The tests use a
harmless ELF executable built from `tests/fixtures/hello.c` with `gcc -Os`,
a ZIP containing a text file, and mock responses for additional DiE signatures.
They do not require Redis or S3.

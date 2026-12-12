import io
import json
import subprocess
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from karton.core import Resource, Task
from karton.core.test import KartonTestCase

from karton.die_classifier import DieClassifier


FIXTURES = Path(__file__).with_name("fixtures")


class DieClassifierTest(KartonTestCase):
    karton_class = DieClassifier

    def test_classifies_elf(self):
        tags = self.karton.process_sample(str(FIXTURES / "hello-linux-x86_64"))

        self.assertIn("die:format_elf64", tags)
        self.assertIn("die:architecture_amd64", tags)
        self.assertTrue(any(tag.startswith("die:compiler_gcc_") for tag in tags), tags)
        self.assertIn("die:language_c", tags)

    def test_forwards_zip_sample_with_tags(self):
        archive = io.BytesIO()
        with ZipFile(archive, "w") as zip_file:
            zip_file.writestr("hello.txt", "Hello!\n")

        self.assertEqual(self.karton.identity, "karton.die-classifier")
        input_headers = [
            {"type": "sample", "stage": "recognized"},
            {"type": "sample", "kind": "raw"},
        ]
        self.assertEqual(self.karton.filters, input_headers)
        for headers in input_headers:
            with self.subTest(headers=headers):
                sample = Resource("hello.zip", content=archive.getvalue())
                tasks = self.run_task(Task(headers, payload={"sample": sample}))

                self.assertEqual(len(tasks), 1)
                result = tasks[0]
                self.assertEqual(result.headers["type"], "sample")
                self.assertEqual(result.headers["stage"], "analyzed")
                self.assertEqual(result.headers["origin"], self.karton.identity)
                self.assertEqual(set(result.payload), {"sample", "tags"})
                self.assertResourceEqual(result.get_resource("sample"), sample, "sample")
                tags = result.get_payload("tags")
                self.assertIn("die:format_zip", tags)
                self.assertIn("die:format_zip_2.0", tags)
                self.assertFalse(any(tag.startswith("die:architecture_") for tag in tags))

    @patch("karton.die_classifier.die_classifier.subprocess.check_output")
    def test_nested_detections_keep_multiple_distinct_signatures(self, check_output):
        packer = {"type": "packer", "name": "Example Packer", "version": "2.0"}
        scan = {
            "detects": [
                {
                    "filetype": "PE32+",
                    "values": [
                        packer,
                        {"type": "Packer", "name": "Another Packer", "info": "x86-64"},
                        {"type": "protector", "name": "Example Protector", "info": None},
                        {"type": "compiler", "name": None},
                    ],
                },
                {"filetype": "PE32+", "values": [packer]},
                {"values": []},
            ],
        }
        check_output.side_effect = [
            json.dumps(scan).encode(),
            b'{"data":{"Info":{"File type":"PE32+","Architecture":"AMD64"}}}',
        ]

        self.assertCountEqual(
            self.karton.process_sample("sample.exe"),
            [
                "die:format_pe32+",
                "die:packer_example_packer_2.0",
                "die:packer_another_packer_x86_64",
                "die:protector_example_protector",
                "die:architecture_amd64",
            ],
        )

    @patch("karton.die_classifier.die_classifier.subprocess.check_output")
    def test_legacy_flat_detections_survive_missing_metadata(self, check_output):
        scan = {
            "detects": [
                {"type": "Archive", "name": "Zip", "version": "2.0", "options": "1 file"},
                {"type": "Archive", "name": "Zip", "options": "2 files, encrypted"},
                {"type": "compiler", "name": "Delphi", "version": "7.0 build 8"},
                {"type": "library", "name": ".NET", "options": "v4.0.30319"},
            ],
        }
        check_output.side_effect = [
            json.dumps(scan).encode(),
            subprocess.CalledProcessError(1, ["diec", "-i"]),
        ]

        with self.assertLogs(self.karton.log, level="WARNING"):
            self.assertCountEqual(
                self.karton.process_sample("sample.zip"),
                [
                    "die:archive_zip_2.0",
                    "die:archive_zip_encrypted",
                    "die:compiler_delphi_7.0",
                    "die:library_.net_v4.0.30319",
                ],
            )

    @patch("karton.die_classifier.die_classifier.subprocess.check_output")
    def test_invalid_scan_json_does_not_send_task(self, check_output):
        check_output.return_value = b"not JSON"
        sample = Resource("hello.bin", content=b"\x00\x01")

        task = Task({"type": "sample", "kind": "raw"}, payload={"sample": sample})
        with self.assertLogs(self.karton.log, level="WARNING"):
            tasks = self.run_task(task)

        self.assertEqual(tasks, [])

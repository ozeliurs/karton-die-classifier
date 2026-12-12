import io
import json
import subprocess
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import Mock, call, patch
from zipfile import ZipFile

from karton.core import Resource, Task
from karton.core.resource import RemoteResource
from karton.core.test import ConfigMock, KartonTestCase

from karton.die_classifier import DieClassifier


FIXTURES = Path(__file__).with_name("fixtures")
DIEC = "karton.die_classifier.die_classifier.subprocess.check_output"
RAW = {"type": "sample", "kind": "raw"}
RECOGNIZED = {"type": "sample", "stage": "recognized"}
MIB = 1024 * 1024


class DieClassifierTest(KartonTestCase):
    karton_class = DieClassifier

    def setUp(self):
        super().setUp()
        self.completed_scans = {}
        self.backend.redis = Mock()
        self.backend.redis.get.side_effect = self.completed_scans.get
        self.backend.redis.exists.side_effect = self.completed_scans.__contains__
        self.backend.redis.set.side_effect = self.record_scan
        self.backend.redis.lock.return_value = nullcontext()
        self.backend.get_object = Mock(
            side_effect=lambda bucket, uid: io.BytesIO(self.backend.buckets[bucket][uid])
        )

    def record_scan(self, key, value, *, ex):
        self.completed_scans[key] = value

    def configured_worker(self, **settings):
        config = ConfigMock()
        for key, value in settings.items():
            config.set("die", key, value)
        return DieClassifier(config=config, backend=self.backend)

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
        input_headers = [RECOGNIZED, RAW]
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

    @patch(DIEC)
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

    @patch(DIEC)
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

    @patch(DIEC)
    def test_invalid_scan_json_does_not_send_task(self, check_output):
        check_output.return_value = b"not JSON"
        sample = Resource("hello.bin", content=b"\x00\x01")

        task = Task(RAW, payload={"sample": sample})
        with self.assertLogs(self.karton.log, level="WARNING"):
            tasks = self.run_task(task)

        self.assertEqual(tasks, [])

    @patch(DIEC)
    def test_default_and_configured_timeouts_apply_to_both_calls(self, check_output):
        self.assertEqual(self.karton.max_file_size, 50 * MIB)
        for worker, timeout in ((self.karton, 60), (self.configured_worker(scan_timeout="7"), 7)):
            with self.subTest(timeout=timeout):
                check_output.reset_mock()
                check_output.side_effect = [b'{"detects": []}', b'{"data": {}}']

                self.assertEqual(worker.process_sample("sample.bin"), [])
                self.assertEqual(check_output.call_args_list, [
                    call(["diec", "-j", "-b", "--", "sample.bin"], timeout=timeout),
                    call(["diec", "-j", "-i", "--", "sample.bin"], timeout=timeout),
                ])

    def test_rejects_nonpositive_limits(self):
        for key, value in (("scan_timeout", "0"), ("max_file_size_mib", "-1")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "must be positive"):
                self.configured_worker(**{key: value})

    @patch(DIEC)
    def test_scan_execution_errors_leave_no_result_or_completion_marker(self, check_output):
        for error in (
            FileNotFoundError("diec"),
            PermissionError("diec"),
            subprocess.CalledProcessError(1, ["diec"]),
            subprocess.TimeoutExpired(["diec"], 60),
        ):
            with self.subTest(error=type(error).__name__):
                check_output.reset_mock(side_effect=True)
                check_output.side_effect = error
                task = Task(RAW, payload={"sample": Resource("sample.bin", b"sample")})

                with self.assertLogs(self.karton.log, level="WARNING"):
                    self.assertEqual(self.run_task(task), [])

                check_output.assert_called_once()
                self.backend.redis.set.assert_not_called()

    @patch(DIEC)
    def test_metadata_timeout_keeps_signature_tags(self, check_output):
        check_output.side_effect = [
            b'{"detects": [{"filetype": "ZIP", "values": []}]}',
            subprocess.TimeoutExpired(["diec", "-i"], 60),
        ]
        task = Task(RAW, payload={"sample": Resource("sample.bin", b"sample")})

        with self.assertLogs(self.karton.log, level="WARNING"):
            result, = self.run_task(task)

        self.assertEqual(result.get_payload("tags"), ["die:format_zip"])

    @patch(DIEC)
    def test_known_oversize_is_skipped_before_download(self, check_output):
        self.karton = self.configured_worker(max_file_size_mib="1")
        sample = Resource("oversize.bin", b"\x01" * (MIB + 1))

        self.assertEqual(self.run_task(Task(RAW, payload={"sample": sample})), [])

        self.backend.get_object.assert_not_called()
        check_output.assert_not_called()

    @patch(DIEC)
    def test_download_stops_at_limit_for_missing_or_underreported_size(self, check_output):
        self.karton = self.configured_worker(max_file_size_mib="1")
        content = b"\x01" * (MIB + 128)
        for size in (None, 1):
            with self.subTest(size=size):
                stream = io.BytesIO(content)
                self.backend.get_object.side_effect = None
                response = Mock(wraps=stream)
                self.backend.get_object.return_value = response
                sample = Resource("oversize.bin", content)
                with patch.object(RemoteResource, "size", size):
                    self.assertEqual(self.run_task(Task(RAW, payload={"sample": sample})), [])

                self.assertEqual(response.read.call_args_list, [call(MIB), call(1)])
                self.assertTrue(stream.closed)
                check_output.assert_not_called()

    def test_accepts_sample_exactly_at_size_limit(self):
        self.karton = self.configured_worker(max_file_size_mib="1")
        sample = Resource("limit.bin", b"\x01" * MIB)

        with patch.object(
            self.karton, "process_sample", return_value=["die:format_binary"]
        ) as scan:
            result, = self.run_task(Task(RAW, payload={"sample": sample}))

        self.assertEqual(result.get_payload("tags"), ["die:format_binary"])
        scan.assert_called_once()

    def test_raw_and_recognized_duplicates_are_skipped_in_either_order(self):
        with patch.object(
            self.karton, "process_sample", return_value=["die:format_binary"]
        ) as scan:
            for first, second in ((RAW, RECOGNIZED), (RECOGNIZED, RAW)):
                with self.subTest(first=first):
                    # The same bytes must still be scanned in each new analysis.
                    sample = Resource("sample.bin", b"sample")
                    payload = {"sample": sample}
                    initial = Task(first, payload=payload)
                    duplicate = Task(second, root_uid=initial.root_uid, payload=payload)

                    self.assertEqual(len(self.run_task(initial)), 1)
                    self.assertEqual(self.run_task(duplicate), [])

        self.assertEqual(scan.call_count, 2)
        self.assertEqual(self.backend.get_object.call_count, 2)

    def test_dedup_uses_bytes_and_does_not_skip_different_samples_in_same_tree(self):
        original = Resource("original.bin", b"first sample")
        original.metadata["sha256"] = None
        initial = Task(RAW, payload={"sample": original})
        same = Resource("renamed.bin", b"first sample")
        different = Resource("second.bin", b"different sample", sha256=same.sha256)

        with patch.object(
            self.karton, "process_sample", return_value=["die:format_binary"]
        ) as scan:
            self.assertEqual(len(self.run_task(initial)), 1)
            for sample, expected in ((same, 0), (different, 1)):
                with self.subTest(sample=sample.name):
                    task = Task(RECOGNIZED, root_uid=initial.root_uid, payload={"sample": sample})
                    self.assertEqual(len(self.run_task(task)), expected)

        self.assertEqual(scan.call_count, 2)

    def test_rechecks_completion_after_acquiring_lock(self):
        @contextmanager
        def lock(key, **kwargs):
            self.completed_scans[key.removesuffix(":lock")] = "other worker's resource"
            yield

        self.backend.redis.lock.side_effect = lock
        task = Task(RAW, payload={"sample": Resource("sample.bin", b"sample")})

        with patch.object(self.karton, "process_sample") as scan:
            self.assertEqual(self.run_task(task), [])

        scan.assert_not_called()

    def test_recognized_task_can_retry_failed_raw_scan(self):
        payload = {"sample": Resource("sample.bin", b"sample")}
        raw = Task(RAW, payload=payload)
        recognized = Task(RECOGNIZED, root_uid=raw.root_uid, payload=payload)

        with patch.object(self.karton, "process_sample", side_effect=[None, ["die:format_binary"]]):
            self.assertEqual(self.run_task(raw), [])
            result, = self.run_task(recognized)

        self.assertEqual(result.get_payload("tags"), ["die:format_binary"])

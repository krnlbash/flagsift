import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

from flagsift import __version__
from flagsift.carve import MAX_ARTIFACT_BYTES, MAX_SOURCE_BYTES, carve_range
from flagsift.cli import main
from flagsift.reuse import ReuseError, load_report

ROOT = Path(__file__).resolve().parents[1]


class CarveTests(unittest.TestCase):
    def test_exact_middle_range_and_independent_hashes(self):
        raw = bytes(range(256)) * 4
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source.bin'; source.write_bytes(raw)
            output = Path(tmp) / 'out'
            result = carve_range(source, 255, 258, output)
            artifact = (output / 'artifact.bin').read_bytes()
            self.assertEqual(artifact, raw[255:513])
            self.assertEqual(result['source']['sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(result['artifact']['sha256'], hashlib.sha256(artifact).hexdigest())
            self.assertEqual(result['artifact']['size_bytes'], 258)
            self.assertEqual(result['selection'], {'offset': 255, 'length': 258, 'end_offset_exclusive': 513})
            self.assertEqual(json.loads((output / 'derive.json').read_text()), result)
            self.assertEqual(result['tool']['version'], __version__)

    def test_first_last_and_complete_file_ranges(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source'; source.write_bytes(b'\x00abc\xff')
            for i, (offset, length, expected) in enumerate(((0, 1, b'\x00'), (4, 1, b'\xff'), (0, 5, b'\x00abc\xff'))):
                out = Path(tmp) / str(i)
                carve_range(source, offset, length, out)
                self.assertEqual((out / 'artifact.bin').read_bytes(), expected)

    def test_committed_png_trailer_using_independent_chunk_walk(self):
        source = ROOT / 'examples/compact-demo.png'; raw = source.read_bytes()
        self.assertEqual(raw[:8], b'\x89PNG\r\n\x1a\n')
        offset = 8
        while True:
            length = struct.unpack_from('>I', raw, offset)[0]
            kind = raw[offset+4:offset+8]; body = raw[offset+8:offset+8+length]
            self.assertEqual(zlib.crc32(kind + body) & 0xffffffff, struct.unpack_from('>I', raw, offset+8+length)[0])
            offset += 12 + length
            if kind == b'IEND': break
        self.assertEqual(offset, 5899)
        self.assertEqual(raw[offset:], b'FLAGSIFT_COMPACT_DEMO_TAIL\n')
        with tempfile.TemporaryDirectory() as tmp:
            result = carve_range(source, offset, len(raw) - offset, Path(tmp)/'tail')
            self.assertEqual(result['selection']['length'], 27)
            self.assertEqual((Path(tmp)/'tail/artifact.bin').read_bytes(), raw[offset:])

    def test_source_contents_permissions_and_recorded_metadata_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abcdef'); source.chmod(0o640)
            before = source.stat()
            result = carve_range(source, 1, 3, Path(tmp)/'out')
            self.assertEqual(source.read_bytes(), b'abcdef')
            self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o640)
            self.assertEqual(result['source']['source_mtime_ns'], before.st_mtime_ns)
            self.assertEqual(result['source']['source_ctime_ns'], before.st_ctime_ns)
            self.assertEqual(result['source']['hash_scope'], 'complete snapshot')

    def test_invalid_ranges_create_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abc')
            for offset, length in ((3, 1), (2, 2), (0, 4), (10, 1)):
                out = Path(tmp)/'no-output'
                with self.assertRaisesRegex(ValueError, 'range exceeds'): carve_range(source, offset, length, out)
                self.assertFalse(out.exists())

    def test_empty_input_cannot_yield_successful_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'empty'; source.touch()
            with self.assertRaises(ValueError): carve_range(source, 0, 1, Path(tmp)/'out')
            self.assertFalse((Path(tmp)/'out').exists())

    def test_parameter_types_and_absolute_limits_rejected_before_snapshot(self):
        cases = [(-1, 1, 10), (True, 1, 10), (0.0, 1, 10), ('0', 1, 10),
                 (0, 0, 10), (0, -1, 10), (0, True, 10), (0, 1.0, 10),
                 (MAX_SOURCE_BYTES, 1, 10), (0, MAX_ARTIFACT_BYTES+1, 10),
                 (0, 1, 0), (0, 1, True), (0, 1, MAX_SOURCE_BYTES+1)]
        with patch('flagsift.carve.snapshot_input', side_effect=AssertionError('Snapshot must not run')):
            for offset, length, limit in cases:
                with self.assertRaises(ValueError): carve_range(Path('absent'), offset, length, Path('out'), limit)

    def test_exact_artifact_cap_and_one_byte_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; raw = b'A' * MAX_ARTIFACT_BYTES; source.write_bytes(raw + b'B')
            out = Path(tmp)/'exact'
            result = carve_range(source, 0, MAX_ARTIFACT_BYTES, out)
            self.assertEqual(result['artifact']['sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual((out/'artifact.bin').stat().st_size, MAX_ARTIFACT_BYTES)
            with self.assertRaises(ValueError): carve_range(source, 0, MAX_ARTIFACT_BYTES+1, Path(tmp)/'over')
            self.assertFalse((Path(tmp)/'over').exists())

    def test_source_cap_applies_to_whole_input_not_requested_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abcd')
            carve_range(source, 0, 1, Path(tmp)/'exact', 4)
            with self.assertRaises(ValueError): carve_range(source, 0, 1, Path(tmp)/'over', 3)
            self.assertFalse((Path(tmp)/'over').exists())

    def test_source_symlink_fifo_directory_and_missing_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); source = base/'source'; source.write_bytes(b'abc')
            (base/'link').symlink_to(source); os.mkfifo(base/'fifo')
            for path in (base/'link', base/'fifo', base, base/'absent'):
                with self.assertRaises((OSError, ValueError)): carve_range(path, 0, 1, base/'out')
                self.assertFalse((base/'out').exists())

    def test_existing_output_file_directory_or_link_not_modified(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); source = base/'source'; source.write_bytes(b'abcdef')
            file = base/'existing'; file.write_bytes(b'KEEP')
            directory = base/'directory'; directory.mkdir(); (directory/'keep').write_bytes(b'KEEP')
            link = base/'link'; link.symlink_to(file)
            broken = base/'broken'; broken.symlink_to(base/'absent')
            for output in (file, directory, link, broken, source):
                with self.assertRaises(ValueError): carve_range(source, 0, 1, output)
            self.assertEqual(file.read_bytes(), b'KEEP')
            self.assertEqual((directory/'keep').read_bytes(), b'KEEP')
            self.assertEqual(source.read_bytes(), b'abcdef')
            self.assertTrue(broken.is_symlink())

    def test_outputs_are_fixed_private_regular_nonexecutable_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abcdef')
            out = Path(tmp)/'out'; carve_range(source, 1, 3, out)
            self.assertEqual({p.name for p in out.iterdir()}, {'artifact.bin', 'derive.json'})
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
            for path in out.iterdir():
                self.assertTrue(stat.S_ISREG(path.stat().st_mode))
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_raw_private_marker_json_and_capture_bytes_are_exact_but_not_in_receipt(self):
        # Explicit carving is a byte copy, separate from the collector export guards.
        cases = [b'-----BEGIN PRIVATE KEY-----\nFAKE_TEST_ONLY_SECRET\n-----END PRIVATE KEY-----',
                 b'{"private_key":"FAKE_TEST_ONLY_SECRET"}', b'\x0a\x0d\x0d\x0aFAKE_TEST_ONLY_SECRET']
        with tempfile.TemporaryDirectory() as tmp:
            for i, raw in enumerate(cases):
                source = Path(tmp)/f'SENSITIVE_FILENAME_{i}'; source.write_bytes(raw)
                out = Path(tmp)/str(i); receipt = carve_range(source, 0, len(raw), out)
                self.assertEqual((out/'artifact.bin').read_bytes(), raw)
                rendered = json.dumps(receipt)
                self.assertNotIn('FAKE_TEST_ONLY_SECRET', rendered)
                self.assertNotIn('SENSITIVE_FILENAME', rendered)
                self.assertNotIn('BEGIN PRIVATE KEY', rendered)

    def test_no_target_execution_native_process_or_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'#!/bin/sh\ntouch SHOULD_NOT_RUN\n')
            with (patch('subprocess.Popen', side_effect=AssertionError('Subprocess forbidden')),
                  patch('socket.socket', side_effect=AssertionError('Socket forbidden'))):
                carve_range(source, 0, source.stat().st_size, Path(tmp)/'out')
            self.assertFalse((Path(tmp)/'SHOULD_NOT_RUN').exists())

    def test_archive_member_paths_are_never_extracted_or_used_as_output_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'unsafe.zip'
            with zipfile.ZipFile(source, 'w') as archive: archive.writestr('../ESCAPED', 'fixture')
            out = Path(tmp)/'out'; carve_range(source, 0, source.stat().st_size, out)
            self.assertEqual((out/'artifact.bin').read_bytes(), source.read_bytes())
            self.assertFalse((Path(tmp)/'ESCAPED').exists())
            self.assertEqual({p.name for p in out.iterdir()}, {'artifact.bin', 'derive.json'})

    def test_snapshot_change_failure_prevents_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch('flagsift.carve.snapshot_input', side_effect=ValueError('Input changed during acquisition')):
                with self.assertRaises(ValueError): carve_range(Path('source'), 0, 1, Path(tmp)/'out')
            self.assertFalse((Path(tmp)/'out').exists())

    def test_output_path_replacement_cannot_redirect_child_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abcdef')
            out = Path(tmp)/'out'; moved = Path(tmp)/'moved'; original_open = os.open
            def replacing_open(path, flags, *args, **kwargs):
                fd = original_open(path, flags, *args, **kwargs)
                if path == out:
                    out.rename(moved); out.mkdir()
                return fd
            with patch('flagsift.carve.os.open', side_effect=replacing_open):
                with self.assertRaises(OSError): carve_range(source, 1, 3, out)
            self.assertEqual(list(out.iterdir()), [])
            self.assertEqual((moved/'artifact.bin').read_bytes(), b'bcd')

    def test_write_failure_leaves_no_successful_receipt_or_source_change(self):
        import flagsift.carve as module
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abcdef')
            out = Path(tmp)/'out'; original_write = module._write_at
            def fail_receipt(directory, name, data):
                if name == 'derive.json': raise OSError('Simulated write failure')
                return original_write(directory, name, data)
            with patch('flagsift.carve._write_at', side_effect=fail_receipt):
                with self.assertRaises(OSError): carve_range(source, 0, 3, out)
            self.assertEqual(source.read_bytes(), b'abcdef')
            self.assertEqual((out/'artifact.bin').read_bytes(), b'abc')
            self.assertFalse((out/'derive.json').exists())

    def test_derived_receipt_is_not_admitted_as_triage_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abcdef')
            out = Path(tmp)/'out'; carve_range(source, 0, 3, out)
            with self.assertRaises(ReuseError): load_report(out/'derive.json')


class CarveCLITests(unittest.TestCase):
    def test_decimal_and_hex_ranges_are_equivalent(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(bytes(range(32)))
            for i, args in enumerate((['--offset', '016', '--length', '4'], ['--offset', '0X10', '--length', '0x4'])):
                out = Path(tmp)/str(i)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(['carve', str(source), *args, '--out', str(out)]), 0)
                self.assertEqual((out/'artifact.bin').read_bytes(), bytes(range(16, 20)))

    def test_missing_range_or_output_arguments_fail(self):
        for args in ([], ['--offset', '0'], ['--offset', '0', '--length', '1']):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                main(['carve', 'unused', *args])
            self.assertEqual(raised.exception.code, 2)

    def test_bad_count_spellings_are_rejected(self):
        for value in ('-1', '+1', '1.0', '1e2', '0x', '0b1', '1_000', '9'*17, ' 1'):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                main(['carve', 'unused', '--offset', value, '--length', '1', '--out', 'unused'])
            self.assertEqual(raised.exception.code, 2)

    def test_invalid_range_reports_exit_two_and_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abc'); out = Path(tmp)/'out'
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                self.assertEqual(main(['carve', str(source), '--offset', '2', '--length', '2', '--out', str(out)]), 2)
            self.assertIn('no prefix was carved', error.getvalue())
            self.assertFalse(out.exists())

    def test_cli_write_failure_returns_two_without_printing_source_values(self):
        error = io.StringIO(); output = io.StringIO()
        with (patch('flagsift.cli.carve_range', side_effect=OSError('PRIVATE_PATH')),
              contextlib.redirect_stdout(output), contextlib.redirect_stderr(error)):
            self.assertEqual(main(['carve', 'unused', '--offset', '0', '--length', '1', '--out', 'unused']), 2)
        self.assertEqual(output.getvalue(), '')
        self.assertNotIn('PRIVATE_PATH', error.getvalue())

    def test_cli_output_parent_permissions_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'source'; source.write_bytes(b'abc'); out = Path(tmp)/'new-parent/out'
            args = ['carve', str(source), '--offset', '0', '--length', '1', '--out', str(out)]
            with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(main(args), 0)
            self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)
            with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(main(args), 2)
            self.assertEqual((out/'artifact.bin').read_bytes(), b'a')

    def test_linux_requirement_and_interrupt_exit(self):
        args = ['carve', 'unused', '--offset', '0', '--length', '1', '--out', 'unused']
        with patch('flagsift.cli.platform.system', return_value='Windows'), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(args), 2)
        with patch('flagsift.cli.carve_range', side_effect=KeyboardInterrupt), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(args), 130)

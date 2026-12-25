import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

from flagsift.cli import main
from flagsift.reuse import ReuseError, decode_json, load_report
from flagsift.verify import MAX_SIDECAR_BYTES, MAX_TOTAL_BYTES, same_json, verify_evidence
from test_reuse import encode, fixture


def make_run(root, document=None):
    document = fixture() if document is None else document
    root.mkdir()
    (root / 'report.json').write_bytes(encode(document))
    (root / 'evidence').mkdir()
    for record in document['evidence']:
        (root / 'evidence' / (record['id'] + '.json')).write_bytes(encode(record))
    return root / 'report.json', root / 'evidence'


class EvidenceVerificationTests(unittest.TestCase):
    def test_committed_reports_and_sidecars_match_with_recomputed_hashes(self):
        repo = Path(__file__).resolve().parents[1]
        reports = list((repo / 'examples').glob('*-report/report.json'))
        self.assertEqual(len(reports), 7)
        for path in reports:
            with self.subTest(path=path):
                before = path.read_bytes()
                result = verify_evidence(path, path.parent / 'evidence')
                self.assertEqual(result['status'], 'consistent')
                self.assertTrue(result['all_records_compared'])
                self.assertEqual(result['source_report']['sha256'], hashlib.sha256(before).hexdigest())
                self.assertEqual(len(result['records']), len(json.loads(before)['evidence']))
                for record in result['records']:
                    raw = (path.parent / 'evidence' / record['filename']).read_bytes()
                    self.assertEqual(record['file_sha256'], hashlib.sha256(raw).hexdigest())
                    self.assertEqual(record['file_bytes'], len(raw))
                self.assertEqual(path.read_bytes(), before)

    def test_changed_sidecar_detected_even_while_report_validation_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            entry = json.loads((directory / 'E001.json').read_text())
            entry['sha256'] = '0' * 64
            (directory / 'E001.json').write_bytes(encode(entry))
            load_report(report)
            result = verify_evidence(report, directory)
            self.assertEqual(result['status'], 'inconsistent')
            self.assertEqual(result['status_counts'], {'mismatch': 1})
            self.assertTrue(result['all_records_compared'])

    def test_missing_evidence_and_mixed_problem_counts(self):
        document = fixture()
        document['evidence'] += [{'id': 'E002', 'kind': 'fixture'}, {'id': 'E003', 'kind': 'fixture'}]
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run', document)
            (directory / 'E002.json').unlink()
            (directory / 'E003.json').write_text('{bad json}')
            result = verify_evidence(report, directory)
            self.assertEqual(result['status_counts'], {'matched': 1, 'missing': 1, 'invalid_json': 1})
            self.assertEqual(result['status'], 'inconsistent')
            self.assertFalse(result['all_records_compared'])

    def test_explicit_directory_required_and_no_implicit_sibling_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            explicit = Path(tmp) / 'copies'; directory.rename(explicit)
            directory.symlink_to('/nonexistent')
            (explicit / 'UNEXPECTED_SECRET').symlink_to('/dev/null')
            original_scandir = os.scandir
            expected_inode = explicit.stat().st_ino
            def scoped_scandir(path):
                info = os.fstat(path) if isinstance(path, int) else os.stat(path)
                if info.st_ino == expected_inode:
                    raise AssertionError('Evidence directory enumeration')
                return original_scandir(path)
            with patch('os.scandir', side_effect=scoped_scandir):
                self.assertEqual(verify_evidence(report, explicit)['status'], 'consistent')
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                main(['verify', str(report)])
            self.assertEqual(raised.exception.code, 2)

    def test_whitespace_member_order_bom_and_unicode_escapes_are_ignored(self):
        document = fixture(); document['evidence'][0]['label'] = 'é'
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run', document)
            reversed_record = dict(reversed(list(document['evidence'][0].items())))
            raw = b'\xef\xbb\xbf' + json.dumps(reversed_record, ensure_ascii=False, indent=4).encode()
            (directory / 'E001.json').write_bytes(raw)
            result = verify_evidence(report, directory)
            self.assertEqual(result['status'], 'consistent')
            self.assertEqual(result['records'][0]['file_sha256'], hashlib.sha256(raw).hexdigest())

    def test_boolean_integer_string_null_and_array_order_are_distinct(self):
        for left, right in ((b'1', b'true'), (b'1', b'"1"'), (b'0', b'false'),
                            (b'null', b'"null"'), (b'[1,2]', b'[2,1]'), (b'{}', b'[]')):
            self.assertFalse(same_json(decode_json(left, literal_numbers=True), decode_json(right, literal_numbers=True)))

    def test_number_spelling_is_exact_including_negative_zero(self):
        for left, right in ((b'1', b'1.0'), (b'1e0', b'1.0'), (b'0.0', b'-0.0'), (b'0', b'-0')):
            self.assertFalse(same_json(decode_json(left, literal_numbers=True), decode_json(right, literal_numbers=True)))

    def test_float_rounding_cannot_conceal_changed_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            raw = report.read_bytes().replace(b'"kind": "file_snapshot"', b'"precision_probe": 9007199254740992.0, "kind": "file_snapshot"')
            report.write_bytes(raw)
            path = directory / 'E001.json'
            raw = path.read_bytes().replace(b'"kind": "file_snapshot"', b'"precision_probe": 9007199254740993.0, "kind": "file_snapshot"')
            path.write_bytes(raw)
            self.assertEqual(float('9007199254740992.0'), float('9007199254740993.0'))
            self.assertEqual(verify_evidence(report, directory)['status_counts'], {'mismatch': 1})

    def test_duplicate_escaped_names_invalid_encoding_and_nonfinite_are_rejected(self):
        bad_values = [b'{"id":"E001","i\\u0064":"E001"}', b'\xff', b'NaN', b'Infinity',
                      b'{"bad":"\\ud800"}', b'{} trailing', b'{"a":1,"a":1}']
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            for raw in bad_values:
                with self.subTest(raw=raw):
                    (directory / 'E001.json').write_bytes(raw)
                    self.assertEqual(verify_evidence(report, directory)['status_counts'], {'invalid_json': 1})

    def test_sidecar_json_depth_and_numeric_token_limits(self):
        cases = [b'[' * 33 + b'0' + b']' * 33, b'1' * 129, b'0.' + b'0' * 127]
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            for raw in cases:
                (directory / 'E001.json').write_bytes(raw)
                result = verify_evidence(report, directory)
                self.assertEqual(result['status'], 'incomplete')
                self.assertEqual(result['status_counts'], {'unsupported': 1})
        self.assertTrue(same_json(decode_json(b'0.' + b'0' * 126, literal_numbers=True),
                                  decode_json(b'0.' + b'0' * 126, literal_numbers=True)))

    def test_exact_per_file_byte_limit_and_one_byte_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            path = directory / 'E001.json'; raw = path.read_bytes()
            path.write_bytes(raw + b' ' * (MAX_SIDECAR_BYTES - len(raw)))
            result = verify_evidence(report, directory)
            self.assertEqual(result['status'], 'consistent')
            self.assertEqual(result['sidecar_bytes_read'], MAX_SIDECAR_BYTES)
            with path.open('ab') as stream: stream.write(b' ')
            with patch('flagsift.verify.os.read', side_effect=AssertionError('oversized file read')):
                result = verify_evidence(report, directory)
            self.assertEqual(result['status_counts'], {'too_large': 1})
            self.assertEqual(result['sidecar_bytes_read'], 0)

    def test_aggregate_budget_is_exact_and_continues_reporting_unread_records(self):
        document = fixture()
        document['evidence'] += [{'id': 'E002', 'kind': 'fixture'}, {'id': 'E003', 'kind': 'fixture'}]
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run', document)
            for name in ('E001.json', 'E002.json'):
                path = directory / name; raw = path.read_bytes()
                path.write_bytes(raw + b' ' * (MAX_SIDECAR_BYTES - len(raw)))
            result = verify_evidence(report, directory)
            self.assertEqual(result['sidecar_bytes_read'], MAX_TOTAL_BYTES)
            self.assertEqual(result['status_counts'], {'matched': 2, 'budget_exceeded': 1})
            self.assertEqual(result['status'], 'incomplete')

    def test_invalid_bytes_also_consume_total_budget(self):
        document = fixture(); document['evidence'].append({'id': 'E002', 'kind': 'fixture'})
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run', document)
            (directory / 'E001.json').write_bytes(b'x' * 200)
            with patch('flagsift.verify.MAX_TOTAL_BYTES', 200):
                result = verify_evidence(report, directory)
            self.assertEqual(result['status_counts'], {'invalid_json': 1, 'budget_exceeded': 1})
            self.assertEqual(result['status'], 'inconsistent')

    def test_symlink_fifo_and_directory_sidecars_are_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            path = directory / 'E001.json'; path.unlink()
            for kind in ('symlink', 'fifo', 'directory'):
                if kind == 'symlink': path.symlink_to('/dev/null')
                elif kind == 'fifo': os.mkfifo(path)
                else: path.mkdir()
                with patch('flagsift.verify.os.read', side_effect=AssertionError('unsafe file read')):
                    result = verify_evidence(report, directory)
                self.assertEqual(result['status_counts'], {'unsafe_type': 1})
                path.rmdir() if kind == 'directory' else path.unlink()

    def test_missing_or_final_symlink_evidence_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            link = Path(tmp) / 'link'; link.symlink_to(directory, target_is_directory=True)
            for path in (link, Path(tmp) / 'absent', report):
                with self.assertRaises(OSError): verify_evidence(report, path)

    def test_directory_descriptor_pins_reads_across_path_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            original_open = os.open
            def replacing_open(path, flags, *args, **kwargs):
                fd = original_open(path, flags, *args, **kwargs)
                if path == directory:
                    directory.rename(directory.with_name('moved'))
                    directory.mkdir()
                    (directory / 'E001.json').write_text('{}')
                return fd
            with patch('flagsift.verify.os.open', side_effect=replacing_open):
                result = verify_evidence(report, directory)
            self.assertEqual(result['status'], 'consistent')

    def test_change_during_read_discards_comparison_and_raw_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            path = directory / 'E001.json'; original_read = os.read
            def changing_read(fd, size):
                block = original_read(fd, size)
                with path.open('ab') as stream: stream.write(b' ')
                return block
            with patch('flagsift.verify.os.read', side_effect=changing_read):
                result = verify_evidence(report, directory)
            self.assertEqual(result['status_counts'], {'changed': 1})
            self.assertIsNone(result['records'][0]['file_sha256'])

    def test_short_read_and_io_failure_are_not_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            with patch('flagsift.verify.os.read', return_value=b''):
                self.assertEqual(verify_evidence(report, directory)['status_counts'], {'changed': 1})
            with patch('flagsift.verify.os.read', side_effect=PermissionError('SECRET_PATH')):
                result = verify_evidence(report, directory)
            self.assertEqual(result['status_counts'], {'io_error': 1})
            self.assertNotIn('SECRET_PATH', json.dumps(result))

    def test_invalid_source_refuses_before_opening_evidence_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            report.write_text('{"arbitrary":"SOURCE_SECRET"}')
            with patch('flagsift.verify._read_record', side_effect=AssertionError('evidence read')):
                with self.assertRaises(ReuseError): verify_evidence(report, directory)

    def test_values_unknown_names_and_recorded_commands_are_never_exported_or_run(self):
        document = fixture()
        document['evidence'].append({'id': 'E002', 'kind': 'command', 'status': 'failed',
             'argv': ['DO_NOT_EXECUTE'], 'stdout': 'SECRET_BODY', 'UNKNOWN_PRIVATE_MEMBER': 'PRIVATE_VALUE'})
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run', document)
            with (patch('subprocess.Popen', side_effect=AssertionError('subprocess')),
                  patch('socket.socket', side_effect=AssertionError('network'))):
                result = verify_evidence(report, directory)
            self.assertEqual(result['status'], 'consistent')
            for secret in ('DO_NOT_EXECUTE', 'SECRET_BODY', 'UNKNOWN_PRIVATE_MEMBER', 'PRIVATE_VALUE'):
                self.assertNotIn(secret, json.dumps(result))

    def test_failed_source_check_is_preserved_in_summary(self):
        document = fixture('web')
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run', document)
            result = verify_evidence(report, directory)
            self.assertEqual(result['status'], 'consistent')
            self.assertEqual(result['source_check_status_counts'], {'failed': 1})

    def test_jointly_edited_report_and_copy_can_match_without_authenticity(self):
        document = fixture(); document['evidence'][0]['claimed_fact'] = 'unverified claim'
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run', document)
            self.assertEqual(verify_evidence(report, directory)['status'], 'consistent')

    def test_maximum_declared_inventory_is_fully_reported(self):
        document = fixture()
        document['evidence'] += [{'id': f'E{i:03}', 'kind': 'fixture'} for i in range(2, 1025)]
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run', document)
            result = verify_evidence(report, directory)
            self.assertEqual(result['status_counts'], {'matched': 1024})
            self.assertEqual(result['records'][-1]['source_pointer'], '/evidence/1023')

    def test_demo_cases_reproduce_problem_with_private_outputs_and_no_overwrite(self):
        module = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'examples/make_verify_demo.py'))
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'demo'
            result = module['make_demo'](output)
            self.assertEqual([c['verification']['status'] for c in result['cases']],
                             ['consistent', 'inconsistent', 'inconsistent'])
            self.assertTrue(all(c['report_validation_status'] == 'valid' for c in result['cases']))
            for path in output.rglob('*'):
                self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path.is_dir() else 0o600)
            with self.assertRaises(FileExistsError): module['make_demo'](output)


class VerifyCLITests(unittest.TestCase):
    def test_json_exit_codes_and_no_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            before = report.read_bytes()
            for expected, state in ((0, 'consistent'), (1, 'inconsistent'), (2, 'invalid')):
                if expected == 1: (directory / 'E001.json').unlink()
                if expected == 2: report.write_text('{}')
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main(['verify', str(report), '--evidence-dir', str(directory), '--json'])
                self.assertEqual(code, expected)
                self.assertEqual(json.loads(output.getvalue())['status'], state)
                if expected < 2: self.assertEqual(report.read_bytes(), before)
            self.assertEqual(set(report.parent.iterdir()), {report, directory})

    def test_directory_error_json_does_not_echo_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, _ = make_run(Path(tmp) / 'run')
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main(['verify', str(report), '--evidence-dir', str(Path(tmp)/'SECRET_PATH'), '--json'])
            self.assertEqual(code, 2)
            self.assertNotIn('SECRET_PATH', output.getvalue())

    def test_text_output_describes_inconsistency_without_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            (directory / 'E001.json').write_text('{"PRIVATE":"SECRET_VALUE"}')
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main(['verify', str(report), '--evidence-dir', str(directory)])
            self.assertEqual(code, 1)
            self.assertIn('E001: mismatch', output.getvalue())
            self.assertIn('not authenticity', output.getvalue())
            self.assertNotIn('SECRET_VALUE', output.getvalue())

    def test_source_fifo_symlink_and_directory_fail_promptly(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, directory = make_run(Path(tmp) / 'run')
            link = Path(tmp) / 'link'; link.symlink_to(report)
            fifo = Path(tmp) / 'fifo'; os.mkfifo(fifo)
            for source in (link, fifo, directory):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(['verify', str(source), '--evidence-dir', str(directory), '--json']), 2)

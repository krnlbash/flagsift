import base64
import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wired2ai.cli import main
from wired2ai.crypto import encoding_candidates, rsa_parameters
from wired2ai.jwk import (MAX_DELIMITERS, MAX_DEPTH, MAX_JSON_BYTES, MAX_KEYS,
                          MAX_STRING_CHARS, inspect_jwk, public_uint)
from wired2ai.runner import Runner


def uint(value):
    return base64.urlsafe_b64encode(value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")).decode().rstrip("=")


def rsa(n=3233, e=17, **extra):
    return {"kty": "RSA", "n": uint(n), "e": uint(e), **extra}


def inspect(value):
    return inspect_jwk(json.dumps(value).encode())


class JWKParserTests(unittest.TestCase):
    def test_public_key_and_field_provenance(self):
        status, result, _ = inspect(rsa())
        self.assertEqual(status, "complete")
        row = result["keys"][0]
        self.assertEqual(row["parameters"]["n"], {"decimal": "3233", "bits": 12, "source": "$.n"})
        self.assertEqual(row["parameters"]["e"]["decimal"], "17")
        self.assertEqual(result["rsa_keys_exported"], 1)

    def test_jwks_uses_array_index_provenance(self):
        status, result, _ = inspect({"keys": [rsa(), rsa(49, 3)]})
        self.assertEqual(status, "complete")
        self.assertEqual(result["keys"][1]["parameters"]["n"]["source"], "$.keys[1].n")
        self.assertIn("n is a perfect square", result["keys"][1]["observations"])
        self.assertEqual(result["key_count"], 2)

    def test_canonical_uint_known_values(self):
        for encoded, value in (("AA", 0), ("AQ", 1), ("AQAB", 65537), ("DKE", 3233), ("_w", 255)):
            with self.subTest(encoded=encoded):
                self.assertEqual(public_uint(encoded), value)

    def test_padding_alphabet_whitespace_and_unused_bits_rejected(self):
        for encoded in ("", "AQ==", "AQ=", "AQ\n", " AQ", "+w", "/w", "A", "AR", "AAE", "AAA", "\u00e9Q"):
            with self.subTest(encoded=encoded), self.assertRaises(ValueError):
                public_uint(encoded)

    def test_integer_limit_at_and_over_8192_bits(self):
        value = (1 << 8192) - 1
        self.assertEqual(public_uint(uint(value)), value)
        status, data, notes = inspect(rsa(value))
        self.assertEqual(status, "complete")
        self.assertEqual(data["keys"][0]["parameters"]["n"]["bits"], 8192)
        status, data, notes = inspect(rsa(1 << 8192))
        self.assertEqual(status, "unsupported")
        self.assertFalse(data["keys"][0]["parameters"])
        self.assertIn("8192 bits", str(data))

    def test_wrong_or_missing_public_parameter_types(self):
        for value in (None, True, 3233, 3.5, [], {}):
            for name in ("n", "e"):
                key = rsa()
                key[name] = value
                with self.subTest(name=name, value=value):
                    status, result, _ = inspect(key)
                    self.assertEqual(status, "failed")
                    self.assertFalse(result["keys"][0]["parameters"])
        key = rsa()
        del key["e"]
        self.assertEqual(inspect(key)[0], "failed")

    def test_zero_integer_is_decoded_then_flagged_as_rsa_observation(self):
        status, result, _ = inspect(rsa(0, 0))
        self.assertEqual(status, "complete")
        self.assertEqual(result["keys"][0]["parameters"]["n"]["decimal"], "0")
        self.assertIn("not a valid", result["keys"][0]["observations"][0])

    def test_shared_literal_and_jwk_rsa_observations(self):
        for n, e in ((49, 3), (66, 3), (3233, 3233), (3233, 1)):
            with self.subTest(n=n, e=e):
                literal = rsa_parameters(f"n={n}\ne={e}".encode())
                self.assertEqual(inspect(rsa(n, e))[1]["keys"][0]["observations"], literal["observations"])

    def test_private_symmetric_metadata_and_unknown_values_omitted(self):
        sentinel = "DO_NOT_EXPORT_KEY_VALUES_abcdefghijklmnopqrstuvwxyz"
        key = rsa(**{name: sentinel for name in ("d", "p", "q", "dp", "dq", "qi", "k", "kid", "alg", "use", "x5u", "x5c")})
        key["oth"] = [{"r": sentinel, "d": sentinel, "t": sentinel}]
        key[sentinel] = {sentinel: sentinel}
        status, result, notes = inspect(key)
        self.assertEqual(status, "complete")
        self.assertEqual(result["keys"][0]["secret_fields_present"], ["d", "p", "q", "dp", "dq", "qi", "oth", "k"])
        self.assertNotIn(sentinel, json.dumps([result, notes]))

    def test_unsupported_types_have_no_key_values(self):
        for kind in ("EC", "OKP", "oct", "RSA_WRONG_CASE_secret"):
            with self.subTest(kind=kind):
                status, result, notes = inspect({"kty": kind, "k": "SYMMETRIC_SECRET", "n": "SECRET_VALUE"})
                self.assertEqual(status, "unsupported")
                self.assertFalse(result["keys"][0]["parameters"])
                self.assertNotIn("SYMMETRIC_SECRET", str(result))
                self.assertNotIn("SECRET_VALUE", str(result))
                self.assertNotIn("RSA_WRONG_CASE_secret", str(result))

    def test_non_string_kty_and_non_object_entries(self):
        for key in ({"kty": []}, {"kty": {}}, {"kty": None}, {"kty": ""}, [], None, 3):
            with self.subTest(key=key):
                self.assertEqual(inspect({"keys": [key]})[0], "failed")

    def test_mixed_set_is_partial_with_counts_and_notes(self):
        status, result, notes = inspect({"keys": [rsa(), {"kty": "oct", "k": "SECRET"}, 42]})
        self.assertEqual(status, "partial")
        self.assertEqual(result["entry_status_counts"], {"complete": 1, "failed": 1, "unsupported": 1})
        self.assertIn("1 invalid", " ".join(notes))
        self.assertEqual(result["keys"][2]["source"], "$.keys[2]")

    def test_key_cap_at_boundary_and_over(self):
        for count in (MAX_KEYS, MAX_KEYS + 1):
            with self.subTest(count=count):
                status, result, notes = inspect({"keys": [rsa()] * count})
                self.assertEqual(status, "complete" if count == MAX_KEYS else "partial")
                self.assertEqual(result["keys_inspected"], MAX_KEYS)
                self.assertEqual(result["key_count"], count)
                self.assertEqual(result["selection_truncated"], count > MAX_KEYS)
                if count > MAX_KEYS:
                    self.assertIn("Inspected 16 of 17", " ".join(notes))

    def test_empty_jwks_is_no_match(self):
        status, result, _ = inspect({"keys": []})
        self.assertEqual(status, "no_match")
        self.assertEqual(result["key_count"], 0)

    def test_malformed_or_ambiguous_set_is_rejected(self):
        for value in ({"keys": {}}, {"keys": None}, {"keys": [], "kty": "RSA"}):
            with self.subTest(value=value):
                self.assertEqual(inspect(value)[0], "failed")

    def test_nested_keys_are_not_unwrapped(self):
        status, result, _ = inspect({"jwt": {"jwk": rsa()}})
        self.assertEqual(status, "not_applicable")
        self.assertFalse(result["keys"])
        self.assertEqual(inspect([rsa()])[0], "unsupported")

    def test_json_size_boundary_rejects_whole_document(self):
        document = json.dumps(rsa()).encode()
        exact = document + b" " * (MAX_JSON_BYTES - len(document))
        self.assertEqual(inspect_jwk(exact)[0], "complete")
        status, result, notes = inspect_jwk(exact + b" ")
        self.assertEqual(status, "unsupported")
        self.assertFalse(result["keys"])
        self.assertIn("no prefix parsing", " ".join(notes))

    def test_nesting_boundary_and_quoted_braces(self):
        for depth in (MAX_DEPTH, MAX_DEPTH + 1):
            value = '"[\\\"{}]"'
            value = "[" * (depth - 1) + value + "]" * (depth - 1)
            document = '{"kty":"RSA","n":"DKE","e":"EQ","extra":' + value + "}"
            self.assertEqual(inspect_jwk(document.encode())[0], "complete" if depth == MAX_DEPTH else "unsupported")

    def test_structural_delimiter_boundary(self):
        document = json.dumps(rsa())
        # Original object: 2 braces + 3 colons + 2 commas. Add a member/array and N-1 commas.
        for delimiters in (MAX_DELIMITERS, MAX_DELIMITERS + 1):
            count = delimiters - 10
            data = (document[:-1] + ',"x":[' + ",".join("0" for _ in range(count)) + "]}").encode()
            self.assertEqual(inspect_jwk(data)[0], "complete" if delimiters == MAX_DELIMITERS else "unsupported")

    def test_string_boundary_and_large_integer(self):
        self.assertEqual(inspect(rsa(extra="x" * MAX_STRING_CHARS))[0], "complete")
        self.assertEqual(inspect(rsa(extra="x" * (MAX_STRING_CHARS + 1)))[0], "unsupported")
        data = b'{"kty":"RSA","n":"DKE","e":"EQ","extra":' + b"9" * 4097 + b"}"
        self.assertEqual(inspect_jwk(data)[0], "unsupported")

    def test_duplicate_names_anywhere_reject_all_even_after_key_cap(self):
        for data in (b'{"kty":"RSA","n":"DKE","n":"MQ","e":"EQ"}',
                     b'{"kty":"RSA","n":"DKE","\\u006e":"MQ","e":"EQ"}',
                     b'{"kty":"RSA","n":"DKE","e":"EQ","x":{"SECRET_NAME":0,"SECRET_NAME":1}}',
                     b'{"keys":[' + b','.join(json.dumps(rsa()).encode() for _ in range(MAX_KEYS)) + b',{"x":0,"x":1}]}'):
            with self.subTest(data=data[:20]):
                status, result, notes = inspect_jwk(data)
                self.assertEqual(status, "failed")
                self.assertFalse(result["keys"])
                self.assertNotIn("SECRET_NAME", str([result, notes]))
                self.assertIn("Duplicate JSON member names", notes[0])

    def test_invalid_json_never_echoes_error_input(self):
        for data in (b'{"kty":"RSA",SECRET_IN_ERROR}', b'{"kty":"RSA","x":NaN}',
                     b'{"kty":"RSA","x":Infinity}', b'{"kty":"RSA","x":"\xff"}',
                     b'{"kty":"RSA"} {"x":"SECRET_IN_ERROR"}'):
            status, result, notes = inspect_jwk(data)
            self.assertEqual(status, "failed")
            self.assertNotIn("SECRET_IN_ERROR", str([result, notes]))
            if b'NaN' in data or b'Infinity' in data:
                self.assertIn("Non-finite", notes[0])
            elif b'\xff' in data:
                self.assertIn("UTF-8", notes[0])
            else:
                self.assertIn("syntax at line", notes[0])

    def test_utf8_bom_and_escaped_member_names(self):
        data = b'\xef\xbb\xbf{"k\\u0074y":"RSA","\\u006e":"DKE","e":"EQ"}'
        self.assertEqual(inspect_jwk(data)[0], "complete")
        for encoding in ("utf-16", "utf-32"):
            self.assertEqual(inspect_jwk(json.dumps(rsa()).encode(encoding))[0], "unsupported")

    def test_decoded_json_preview_is_suppressed(self):
        result = encoding_candidates(base64.b64encode(json.dumps(rsa(d="SECRET_DECODED")).encode()))
        self.assertTrue(result["candidates"])
        self.assertNotIn("SECRET_DECODED", str(result))
        self.assertIn("SUPPRESSED", result["candidates"][0]["decoded_preview"])


class JWKIntegrationTests(unittest.TestCase):
    def run_file(self, root, data, category="auto", suffix=".json", strict=False):
        source = root / ("fixture" + suffix)
        source.write_bytes(data)
        output = root / "output"
        args = ["triage", str(source), "--category", category, "--out", str(output), "--markdown-kib", "8"]
        if strict:
            args.append("--strict")
        console = io.StringIO()
        with contextlib.redirect_stdout(console), contextlib.redirect_stderr(console):
            code = main(args)
        report = json.loads((output / "report.json").read_text())
        exported = console.getvalue() + "\n".join(p.read_text() for p in output.rglob("*") if p.is_file())
        return code, report, exported, output

    def test_auto_dispatch_and_evidence_contract_without_native_tools(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(Runner, "run", side_effect=AssertionError("native parser called")):
            code, report, _, output = self.run_file(Path(directory), json.dumps(rsa()).encode(), suffix=".txt", strict=True)
            self.assertEqual(code, 0)
            self.assertEqual(report["category"], "crypto")
            self.assertEqual(report["target"]["format_hint"], "json")
            check = next(c for c in report["checks"] if c["id"] == "K005")
            self.assertEqual(check["status"], "complete")
            self.assertEqual(check["evidence_ids"], ["E001"])
            self.assertEqual(len(report["evidence"]), 1)
            self.assertEqual(len(report["checks"]), 11)
            self.assertLessEqual((output / "context.md").stat().st_size, 8192)

    def test_secret_values_absent_across_all_file_categories_and_export_files(self):
        secret = "DO_NOT_EXPORT_PRIVATE_KEY_1234567890"
        data = json.dumps({"keys": [rsa(d=secret, p=secret, q=secret, oth=[{"r": secret}]),
                                    {"kty": "oct", "k": secret, secret: secret}]}).encode()
        for category in ("auto", "crypto", "pwn", "re", "forensics"):
            with self.subTest(category=category), tempfile.TemporaryDirectory() as directory, \
                    patch.object(Runner, "run", side_effect=AssertionError("native parser called")):
                code, report, exported, _ = self.run_file(Path(directory), data, category)
                self.assertEqual(code, 0)
                self.assertNotIn(secret, exported)
                self.assertNotIn(secret.encode().hex(" "), exported)
                for check in report["checks"]:
                    if check["id"] in {"C003", "C004", "K002", "K003", "K004", "F003", "R005"}:
                        self.assertEqual(check["status"], "skipped")

    def test_malformed_and_oversized_inputs_stay_guarded(self):
        secret = "SECRET_THAT_MUST_STAY_LOCAL"
        for data, suffix in ((b'{"d":"' + secret.encode() + b'",BAD', ".txt"),
                             (b" " * MAX_JSON_BYTES + json.dumps(rsa(d=secret)).encode(), ".txt"),
                             (secret.encode(), ".JWK"),
                             (json.dumps(rsa(d=secret)).encode("utf-16"), ".txt"),
                             (json.dumps(rsa(d=secret)).encode("utf-32"), ".txt"),
                             (b'["' + secret.encode() + b'"]', ".txt")):
            with self.subTest(suffix=suffix, size=len(data)), tempfile.TemporaryDirectory() as directory:
                _, report, exported, _ = self.run_file(Path(directory), data, suffix=suffix)
                self.assertNotIn(secret, exported)
                self.assertNotIn(secret.encode().hex(" "), exported)
                self.assertEqual(next(c for c in report["checks"] if c["id"] == "C004")["status"], "skipped")

    def test_flat_literal_json_remains_available_with_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            _, report, exported, _ = self.run_file(Path(directory), b'{"n":3233,"e":17,"c":2790,"d":"SECRET_LITERAL"}')
            check = next(c for c in report["checks"] if c["id"] == "K003")
            self.assertEqual(check["data"]["parameters"]["n"]["decimal"], "3233")
            self.assertNotIn("SECRET_LITERAL", exported)

    def test_strict_distinguishes_failed_partial_and_unsupported(self):
        cases = ((b'{"kty":"RSA","n":"invalid=","e":"EQ"}', 1, "failed"),
                 (b'{"keys":{}}', 1, "failed"),
                 (json.dumps({"keys": [rsa(), {"kty": "oct", "k": "SECRET"}]}).encode(), 0, "partial"),
                 (json.dumps({"kty": "oct", "k": "SECRET"}).encode(), 0, "unsupported"))
        for data, expected_code, expected_status in cases:
            with self.subTest(status=expected_status), tempfile.TemporaryDirectory() as directory:
                code, report, exported, _ = self.run_file(Path(directory), data, strict=True)
                self.assertEqual(code, expected_code)
                self.assertNotIn("of None keys", exported)
                self.assertEqual(next(c for c in report["checks"] if c["id"] == "K005")["status"], expected_status)

    def test_capped_set_summary_survives_small_markdown_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            _, report, _, output = self.run_file(Path(directory), json.dumps({"keys": [rsa((1 << 8192) - 1)] * 17}).encode())
            markdown = (output / "context.md").read_text()
            self.assertLessEqual(len(markdown.encode()), 8192)
            self.assertIn("16 of 17", markdown)
            self.assertIn("K005", markdown)
            self.assertIn("E001", markdown)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is not installed")
    def test_openssl_generated_rsa_public_values_and_private_omission(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pem = root / "private.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", str(pem)],
                           check=True, capture_output=True, timeout=10)
            # Independent OpenSSL PKCS#1 DER fixture, parsed as a sequence of integers.
            der = subprocess.run(["openssl", "rsa", "-in", str(pem), "-traditional", "-outform", "DER"],
                                 check=True, capture_output=True, timeout=10).stdout

            def item(offset, tag):
                self.assertEqual(der[offset], tag)
                length, offset = der[offset + 1], offset + 2
                if length & 128:
                    count = length & 127
                    length = int.from_bytes(der[offset:offset + count], "big")
                    offset += count
                return offset, offset + length

            offset, end = item(0, 0x30)
            values = []
            while offset < end:
                start, offset = item(offset, 0x02)
                values.append(int.from_bytes(der[start:offset], "big"))
            self.assertEqual(len(values), 9)
            key = {name: uint(value) for name, value in zip(("n", "e", "d", "p", "q", "dp", "dq", "qi"), values[1:])}
            key["kty"] = "RSA"
            code, report, exported, _ = self.run_file(root, json.dumps(key).encode(), strict=True)
            self.assertEqual(code, 0)
            params = next(c for c in report["checks"] if c["id"] == "K005")["data"]["keys"][0]["parameters"]
            self.assertEqual(params["n"]["decimal"], str(values[1]))
            self.assertEqual(params["e"]["decimal"], str(values[2]))
            for value in values[3:]:
                self.assertNotIn(uint(value), exported)
                self.assertNotIn(str(value), exported)

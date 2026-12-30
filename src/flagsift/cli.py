"""Command-line interface for flagsift."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import secrets
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .binary import collect_binary
from .carve import MAX_ARTIFACT_BYTES, MAX_SOURCE_BYTES, carve_range
from .crypto import collect_crypto
from .flags import flag_name
from .files import common_file, snapshot_input
from .forensics import collect_forensics
from .inspector import inspect_command
from .report import Report, clean_text
from .reuse import ReuseError, load_report, validation_summary, write_brief
from .runner import Runner, TOOLS
from .scan import scan_command
from .verify import verify_evidence
from .why import MENU, fail, menu, why_command
from .web import collect_web, display_url, validate_url


def bounded_int(low: int, high: int):
    def parse(value: str) -> int:
        number = int(value)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return number
    return parse


def timeout_value(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or not 0.1 <= number <= 60:
        raise argparse.ArgumentTypeError("timeout must be finite and between 0.1 and 60 seconds")
    return number


def flag_format(value: str) -> str:
    try:
        return flag_name(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def byte_count(low: int, high: int):
    def parse(value: str) -> int:
        if len(value) > 16 or re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", value) is None:
            raise argparse.ArgumentTypeError("use unsigned decimal bytes or a 0x hexadecimal value")
        number = int(value, 16 if value.lower().startswith("0x") else 10)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"byte count must be between {low} and {high}")
        return number
    return parse


COMMANDS = ("scan", "why", "inspect", "doctor", "validate", "verify", "carve", "brief", "triage", "web")


class UsageError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    """Raises usage errors in JSON mode, so that they can be reported as JSON."""
    json_errors = False

    def error(self, message):
        if Parser.json_errors:
            raise UsageError(message)
        super().error(message)


def parser() -> argparse.ArgumentParser:
    root = Parser(description="First look at any CTF challenge: what it is, where to start, and the flag if it is within reach.",
                                   epilog="Start with: flagsift FILE, flagsift FOLDER or flagsift URL (short for flagsift scan ...).")
    root.add_argument("--version", action="version", version=f"flagsift {__version__}")
    commands = root.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Identify files, a folder, a URL or text, search for flags and suggest a start (default command)")
    scan.add_argument("targets", nargs="*", metavar="FILE", help="Files, folders or one http(s) URL; - reads standard input")
    scan.add_argument("--text", help="Scan this text instead of a file")
    scan.add_argument("--key", action="append", default=[], help="Try this key for XOR, Vigenere, Beaufort, AES and RC4; repeatable")
    scan.add_argument("--iv", action="append", default=[], help="IV or counter for AES, 16 characters or 32 hex digits; repeatable")
    scan.add_argument("--flag-format", type=flag_format, action="append", default=[], metavar="NAME", help="Also search for NAME{...}; repeatable")
    scan.add_argument("--json", action="store_true", help="Print all results as JSON")
    scan.add_argument("--max-file-mib", type=bounded_int(1, 256), default=32, help="Read at most this much of each file (default: 32)")
    why = commands.add_parser("why", help="Stuck? Ask if a finding is normal, or where your reasoning goes wrong")
    why.add_argument("file", nargs="?", metavar="FILE", help="The original file, a listing, a data file or a folder with a Git repository")
    why.add_argument("findings", nargs="*", metavar="FINDING", help="A file or folder a tool made, an offset, a piece of text, or - for tool output on standard input")
    why.add_argument("--text", action="append", default=[], help="Ask about this text, even if it looks like a file name or number; repeatable")
    why.add_argument("--rule", help="The challenge's rule for a line, such as 'zeros %% 3 == 0 or ones %% 2 == 0'")
    why.add_argument("--mine", help="Your version of that rule")
    why.add_argument("--got", type=bounded_int(0, 10 ** 12), metavar="COUNT", help="The count your program gave: does your rule explain all of the difference?")
    why.add_argument("--answer", help="Your result, or a file with it")
    why.add_argument("--expected", help="The right result for the same input, or a file with it")
    why.add_argument("--path", help="Offsets of a listing in the order you followed them, such as 15,22,29")
    why.add_argument("--set", action="append", default=[], metavar="REG=VALUE", help="A register value at the start of the listing; repeatable")
    why.add_argument("--explain", action="store_true", help="Show why, not only a nudge")
    why.add_argument("--prove", action="store_true", help="Also show the calculation behind it")
    why.add_argument("--json", action="store_true", help="Print the findings and the byte map as JSON")
    why.add_argument("--max-file-mib", type=bounded_int(1, 256), default=32, help="Largest file to read (default: 32)")
    view = commands.add_parser("inspect", help="Show metadata, strings, bytes or archive contents of a file, or compare two files")
    view.add_argument("file", metavar="FILE")
    what = view.add_mutually_exclusive_group()
    what.add_argument("--meta", action="store_true", help="All metadata: EXIF, GPS, XMP, PNG text, PDF, Office, sound tags")
    what.add_argument("--strings", action="store_true", help="Readable text with hex offsets, ASCII and UTF-16")
    what.add_argument("--members", action="store_true", help="What is inside an archive, nested ones too, without unpacking it to disk")
    what.add_argument("--range", metavar="START:LENGTH", help="Bytes as hex and text, such as 0x20:64 or 0x20-0x60")
    what.add_argument("--compare", metavar="OTHER", help="Where another file differs, and in which part. Exit 1 if it does")
    view.add_argument("--min", type=bounded_int(2, 1000), default=4, help="Shortest string to list (default: 4)")
    view.add_argument("--all", action="store_true", help="List every string")
    view.add_argument("--json", action="store_true", help="Print one JSON document")
    view.add_argument("--max-file-mib", type=bounded_int(1, 256), default=32, help="Read at most this much (default: 32)")
    doctor = commands.add_parser("doctor", help="Show the host and optional native tools")
    doctor.add_argument("--json", action="store_true", help="Emit machine-readable diagnostics")
    validate = commands.add_parser("validate", help="Validate an existing report.json offline; no collectors run")
    validate.add_argument("report", type=Path)
    validate.add_argument("--json", action="store_true", help="Emit validation metadata or a fixed error as JSON")
    verify = commands.add_parser("verify", help="Compare an explicit evidence directory with a saved report, offline")
    verify.add_argument("report", type=Path)
    verify.add_argument("--evidence-dir", type=Path, required=True, help="Directory containing the expected E*.json copies")
    verify.add_argument("--json", action="store_true", help="Emit bounded comparison metadata; never evidence values")
    carve = commands.add_parser("carve", help="Copy an explicit byte range into a raw, unredacted artifact and receipt")
    carve.add_argument("target", type=Path)
    carve.add_argument("--offset", type=byte_count(0, MAX_SOURCE_BYTES - 1), required=True, help="Zero-based byte offset; decimal or 0x hex")
    carve.add_argument("--length", type=byte_count(1, MAX_ARTIFACT_BYTES), required=True, help="Exact byte count; maximum 16 MiB; no implicit to-end mode")
    carve.add_argument("--out", type=Path, required=True, help="New output directory; existing paths are refused")
    carve.add_argument("--max-file-mib", type=bounded_int(1, 256), default=32, help="Maximum complete source snapshot (default: 32 MiB)")
    brief = commands.add_parser("brief", help="Render an existing report.json offline into a new brief directory")
    brief.add_argument("report", type=Path)
    brief.add_argument("--out", type=Path, required=True, help="New output directory; never overwritten")
    brief.add_argument("--markdown-kib", type=bounded_int(8, 256), default=32, help="UTF-8 byte budget in KiB (default: 32)")
    brief.add_argument("--checks", nargs="+", metavar="ID", help="Select existing check IDs; other checks remain in the inventory")
    brief.add_argument("--order", choices=["source", "priority"], default="source",
                       help="Detail order: source (default) or versioned priority rules; ties keep source order")
    brief.add_argument("--detail", choices=["standard", "compact"], default="standard",
                       help="Detail view: standard (default) or bounded PNG/JWK field projections with source pointers")
    triage = commands.add_parser("triage", help="Inspect a regular file without executing it")
    triage.add_argument("target", type=Path)
    triage.add_argument("--category", choices=["auto", "pwn", "re", "crypto", "forensics"], default="auto")
    triage.add_argument("--max-file-mib", type=bounded_int(1, 256), default=32, help="Maximum complete snapshot size (default: 32)")
    triage.add_argument("--flag-format", type=flag_format, action="append", default=[], metavar="NAME",
                        help="Also search for NAME{...}; repeatable. flag, ctf, htb and thm endings are built in")
    triage.add_argument("--deep", action="store_true", help="Forensics: also search inside unencrypted ZIP members, in memory only")
    web = commands.add_parser("web", help="Make bounded GET requests to an explicit HTTP(S) target")
    web.add_argument("target")
    web.add_argument("--ca-bundle", type=Path, metavar="FILE",
                     help="Certificate-only PEM trust bundle for HTTPS; verification stays enabled (maximum 1 MiB, 256 certificates)")
    web.add_argument("--probe-paths", action="store_true", help="Add robots.txt, .git/HEAD and .env with two controls per artifact (up to seven extra scoped GETs)")
    web.add_argument("--max-requests", type=bounded_int(1, 20), default=10, help="Total GET budget, including redirects (default: 10)")
    for command in (triage, web):
        command.add_argument("--out", type=Path, help="New output directory; an existing path is never overwritten")
        command.add_argument("--timeout", type=timeout_value, default=10, help="Seconds per native process/request (default: 10)")
        command.add_argument("--max-output-kib", type=bounded_int(16, 1024), default=64, help="Combined stdout/stderr cap per command (default: 64)")
        command.add_argument("--markdown-kib", type=bounded_int(8, 256), default=32, help="Markdown export budget; JSON retains collected evidence (default: 32)")
        command.add_argument("--strict", action="store_true", help="Exit 1 if a check failed, timed out, or a required collector tool was unavailable")
    return root


def diagnose(as_json: bool) -> int:
    runner = Runner(timeout=3, max_output=8192)
    with tempfile.TemporaryDirectory(prefix="flagsift-doctor-") as directory:
        tools = {tool: {"path": runner.locate(tool), "version": runner.version(tool, Path(directory))} for tool in TOOLS}
    result = {"flagsift": __version__, "python": platform.python_version(), "platform": platform.platform(),
              "tools": tools, "requirements": {"file": "optional format description", "readelf": "ELF detail",
              "openssl": "PEM public components and certificate metadata", "exiftool": "optional forensic metadata",
              "curl": "web collection"}}
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"flagsift {__version__} | Python {platform.python_version()} | {platform.system()}")
        for tool, info in tools.items():
            print(f"{tool:10} {info['version'] if info['path'] else 'unavailable'}")
        print("Missing optional tools reduce coverage and are recorded in each report.")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version"):
        argv.insert(0, "scan")
    elif len(argv) == 1 and argv[0] not in ("doctor", "-h", "--help", "--version") and os.path.isdir(argv[0]):
        argv.insert(0, "scan")  # a challenge folder that happens to be called web or scan
    Parser.json_errors = argv[:1] in (["scan"], ["why"], ["inspect"]) and "--json" in argv
    try:
        args = parser().parse_args(argv)
    except UsageError as exc:
        return fail(str(exc), True, "usage")
    finally:
        Parser.json_errors = False
    if args.command == "why" and not (args.file or args.rule or args.mine or args.answer or args.expected or args.path or args.got is not None):
        if args.json:
            return fail("nothing to check. Use one of: " + "; ".join(usage for _, usage, _ in MENU), True, "usage")
        try:
            chosen = menu()
        except KeyboardInterrupt:
            return 130
        return main(chosen) if chosen else 0
    if args.command in ("scan", "why", "inspect"):
        try:
            return {"scan": scan_command, "why": why_command, "inspect": inspect_command}[args.command](args)
        except KeyboardInterrupt:
            print("flagsift: interrupted", file=sys.stderr)
            return 130
    if platform.system() != "Linux":
        print("flagsift: only scan, why and inspect work on this system; the other commands need Linux.", file=sys.stderr)
        return 2
    old_umask = os.umask(0o077)
    try:
        if args.command == "doctor":
            return diagnose(args.json)
        if args.command == "verify":
            return verify_command(args)
        if args.command == "carve":
            return carve_command(args)
        if args.command in {"validate", "brief"}:
            return reuse_command(args)
        output = args.out or Path("flagsift-runs") / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4))
        if output.exists() or output.is_symlink():
            raise ValueError("Output path already exists; choose a new directory")
        limits = {"timeout_seconds_per_process": args.timeout, "output_bytes_per_command": args.max_output_kib * 1024,
                  "markdown_bytes": args.markdown_kib * 1024, "target_execution": False,
                  "isolation": "private snapshot and bounded subprocesses; not a sandbox"}
        runner = Runner(timeout=args.timeout, max_output=args.max_output_kib * 1024)
        if args.command == "web":
            target = validate_url(args.target)
            limits["max_http_requests"] = args.max_requests
            report = Report("web", {"kind": "url", "url": display_url(target)}, limits)
            with tempfile.TemporaryDirectory(prefix="flagsift-web-") as directory:
                collect_web(report, target, runner, Path(directory), args.probe_paths, args.max_requests,
                            ca_bundle=args.ca_bundle)
        else:
            limits["max_file_bytes"] = args.max_file_mib * 1024 * 1024
            limits["flag_formats"] = args.flag_format
            limits["zip_member_search"] = args.deep
            with snapshot_input(args.target, limits["max_file_bytes"]) as source:
                source.flag_names, source.deep = tuple(args.flag_format), args.deep
                category = args.category
                if category == "auto":
                    category = "re" if source.profile["format_hint"] in {"elf", "pe_candidate"} else (
                        "crypto" if source.profile["format_hint"] in {"text", "json"} else "forensics")
                target = {**source.profile, "category_selection": "heuristic; override with --category" if args.category == "auto" else "explicit"}
                report = Report(category, target, limits)
                strings = common_file(report, source, runner)
                if category in {"pwn", "re"}:
                    collect_binary(report, source, runner, strings)
                elif category == "crypto":
                    collect_crypto(report, source, runner)
                else:
                    collect_forensics(report, source, runner)
        report.write(output, args.markdown_kib * 1024)
        counts = {}
        for check in report.checks:
            counts[check["status"]] = counts.get(check["status"], 0) + 1
        print(f"Report: {clean_text(str(output.absolute() / 'context.md'))}")
        print("Checks: " + ", ".join(f"{name}={count}" for name, count in sorted(counts.items())))
        candidates = report.flag_candidates()
        for row in candidates[:5]:
            print(f"Possible flag ({row['check']}, {row['confidence']}): {clean_text(row['text'][:240])}  [{row['method']}]")
        if len(candidates) > 5:
            print(f"{len(candidates) - 5} more candidates are in the report.")
        print("Review redactions and check statuses before sharing.")
        return 1 if args.strict and any(counts.get(status) for status in ("failed", "timeout", "unavailable")) else 0
    except (OSError, ValueError) as exc:
        print(f"flagsift: {clean_text(str(exc))}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("flagsift: interrupted", file=sys.stderr)
        return 130
    finally:
        os.umask(old_umask)


def reuse_command(args) -> int:
    try:
        loaded = load_report(args.report)
        if args.command == "validate":
            summary = validation_summary(loaded)
            if args.json:
                print(json.dumps(summary, indent=2))
            else:
                print(f"Valid supported report: {summary['check_count']} checks, {summary['evidence_count']} evidence records.")
                print(f"Producer version: {summary['producer_version']} | SHA-256: {summary['source_report_sha256']}")
                print("Structure/references only; authenticity and observation truth remain unverified. No collectors ran.")
        else:
            write_brief(loaded, args.out, args.markdown_kib * 1024, args.checks, order=args.order, detail=args.detail)
            print(f"Brief: {clean_text(str(args.out.absolute() / 'context.md'))}")
            print("Receipt: reuse.json. Imported claims remain untrusted; no target was contacted.")
        return 0
    except (OSError, ValueError) as exc:
        # Filesystem errors may contain filenames; report-data errors use only fixed text/positions.
        if isinstance(exc, OSError):
            status, message = "error", "Report input or output could not be accessed safely: " + (exc.strerror or "filesystem error")
        else:
            status, message = (exc.status if isinstance(exc, ReuseError) else "error"), str(exc)
        if args.command == "validate" and args.json:
            print(json.dumps({"status": status, "error": message, "validator_version": __version__}, indent=2))
        else:
            print("flagsift: " + clean_text(message), file=sys.stderr)
        return 2


def verify_command(args) -> int:
    try:
        result = verify_evidence(args.report, args.evidence_dir)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"Evidence copies: {result['status']}; {result['status_counts'].get('matched', 0)} of {result['expected_records']} match.")
            print(f"Source report SHA-256: {result['source_report']['sha256']}")
            for row in result["records"]:
                if row["status"] != "matched":
                    print(f"{row['id']}: {row['status']}. {row['note']}")
            print("Consistency only; not authenticity or successful collection. Unexpected files and context.md were not checked.")
        return 0 if result["status"] == "consistent" else 1
    except (OSError, ValueError) as exc:
        status = exc.status if isinstance(exc, ReuseError) else "error"
        message = str(exc) if isinstance(exc, ReuseError) else "Report or explicit evidence directory could not be admitted safely."
        if args.json:
            print(json.dumps({"status": status, "error": message, "verifier_version": __version__}, indent=2))
        else:
            print("flagsift: " + clean_text(message), file=sys.stderr)
        return 2


def carve_command(args) -> int:
    try:
        receipt = carve_range(args.target, args.offset, args.length, args.out, args.max_file_mib * 1024 * 1024)
        print(f"Artifact: {clean_text(str(args.out.absolute() / 'artifact.bin'))}")
        print(f"Copied {receipt['selection']['length']} raw bytes; SHA-256: {receipt['artifact']['sha256']}")
        print("Receipt: derive.json. Raw output is unredacted; no target or derived program was executed.")
        return 0
    except (OSError, ValueError) as exc:
        message = str(exc) if isinstance(exc, ValueError) else "Source or output could not be accessed safely; a write failure can leave incomplete output."
        print("flagsift: " + clean_text(message), file=sys.stderr)
        return 2

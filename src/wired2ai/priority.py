"""Versioned ordering of admitted check claims; no inference or target access."""

from __future__ import annotations

POLICY = "triage-priority-0.2"
BANDS = ("collection_gap", "reported_lead", "partial_result", "context", "inactive")
SYMBOL_LEADS = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf",
                "system", "popen", "execve", "win", "flag", "vuln"}


def _object(value) -> dict:
    return value if isinstance(value, dict) else {}


def _rows(value) -> list:
    return value if isinstance(value, list) else []


def _positive(value) -> bool:
    return type(value) is int and value > 0


def _messages(value) -> bool:
    return isinstance(value, list) and any(isinstance(item, str) and item.strip() for item in value)


def _signals(check: dict) -> list[str]:
    """Recognize a small allowlist of existing collector fields, never free text."""
    identifier, data = check["id"], check["data"]
    reasons = []
    if identifier == "F002":
        if data.get("iend_reached") is True and _positive(data.get("trailing_bytes")):
            reasons.append("png_trailing_bytes_reported")
        if _messages(data.get("anomalies")):
            reasons.append("container_anomalies_reported")
        if _positive(data.get("risk_entry_count")):
            reasons.append("zip_entry_risks_reported")
    elif identifier in {"P002", "R002"}:
        if data.get("stack_execution") == "executable stack requested":
            reasons.append("executable_stack_requested")
        if data.get("format") == "pe":
            if _positive(_object(data.get("trailing_data")).get("unclassified_bytes")):
                reasons.append("pe_unclassified_tail_reported")
            if _messages(data.get("anomalies")):
                reasons.append("pe_layout_anomalies_reported")
    elif identifier in {"P003", "R003"} and data.get("format") == "pe":
        if any(_object(row).get("analysis_lead") is True for row in _rows(data.get("symbol_sample"))):
            reasons.append("pe_import_lead_reported")
    elif identifier in {"P004", "R004"}:
        if any(isinstance(_object(row).get("name"), str) and row["name"] in SYMBOL_LEADS
               for row in _rows(data.get("symbols"))):
            reasons.append("elf_symbol_lead_reported")
    elif identifier == "K002":
        if any(_object(row).get("encoding") in ("hex", "base64") for row in _rows(data.get("candidates"))):
            reasons.append("encoding_candidates_reported")
    elif identifier == "K003" and _messages(data.get("observations")):
        reasons.append("rsa_observations_reported")
    elif identifier == "K005":
        if any(_object(row).get("status") == "complete" and _messages(row.get("observations"))
               for row in _rows(data.get("keys"))):
            reasons.append("jwk_rsa_observations_reported")
    elif identifier == "W005":
        for name, classification in (("git_head", "content_consistent_with_git_head"),
                                     ("environment", "content_consistent_with_env")):
            entry = _object(data.get(name))
            if entry.get("classification") == classification and _object(entry.get("comparison")).get("status") == "complete":
                reasons.append(name + "_content_indicator_reported")
    if identifier in {"C005", "F005", "F006", "K006"}:
        if any(_object(row).get("confidence") == "strong" for row in _rows(data.get("flags"))):
            reasons.append("flag_candidate_reported")
        if identifier == "K006" and isinstance(data.get("method"), str):
            reasons.append("rsa_weakness_reported")
        if identifier == "F005" and _rows(_object(data.get("low_bits")).get("findings")):
            reasons.append("png_low_bit_data_reported")
    return reasons


def rank_check(check: dict) -> dict:
    """Return fixed reasons; supported collector data is still an unverified claim."""
    status = check["status"]
    if status in {"failed", "timeout", "unavailable", "unsupported"}:
        band, reasons = "collection_gap", ["status_" + status]
    elif status in {"complete", "partial"}:
        reasons = _signals(check)
        band = "reported_lead" if reasons else ("partial_result" if status == "partial" else "context")
        if status == "partial":
            reasons.append("status_partial")
        if not reasons:
            reasons = ["no_recognized_priority_signal"]
    else:
        band, reasons = "inactive", ["status_" + status]
    return {"id": check["id"], "band": band, "reasons": reasons}


def order_checks(checks: list[dict], order: str) -> tuple[list[dict], dict]:
    """Order selected checks; stable ties follow the source, not CLI ID order."""
    if order == "source":
        ordered, ranks = list(checks), []
    elif order == "priority":
        ranks = [rank_check(check) for check in checks]
        positions = sorted(range(len(checks)), key=lambda i: BANDS.index(ranks[i]["band"]))
        ordered = [checks[i] for i in positions]
        ranks = [ranks[i] for i in positions]
    else:
        raise ValueError("Brief order must be source or priority")
    return ordered, {"mode": order, "policy": POLICY if order == "priority" else "source-0.1",
                     "tie_breaker": "source_order", "detail_order": [check["id"] for check in ordered],
                     "ranks": ranks}

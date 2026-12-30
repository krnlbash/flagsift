"""Search the contents of a capture you already have: follow TCP/UDP streams, read DNS names.

Read-only. It reassembles payloads in capture order (not by TCP sequence), searches them for flags,
runs the usual decoders, and shows readable text such as HTTP requests and FTP commands. It does not
capture traffic, decrypt TLS, or validate anything. Encrypted payloads stay opaque.
"""

from __future__ import annotations

import struct
from collections import OrderedDict

from .flags import decode_layers, merge_flags, search_flags
from .forensics import inspect_pcap
from .packets import _Header
from .pcapng import inspect_pcapng

MAX_PACKETS = 200_000
MAX_STREAMS = 4000
MAX_STREAM_BYTES = 4 << 20
MAX_TOTAL_BYTES = 64 << 20
MAX_NAMES = 20_000
MAX_TEXTS = 12
TEXT_START = ("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "HTTP/", "USER ", "PASS ", "RETR ", "STOR ",
              "HELO ", "EHLO ", "MAIL ", "RCPT ", "AUTH ", "LOGIN", "220 ", "331 ", "230 ", "Host: ",
              "Authorization:", "Cookie:", "User-Agent:", "<?xml", "{", "flag", "CTF", "nc ", "cmd")
SERVICE = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 69: "TFTP",
           80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 1883: "MQTT", 8080: "HTTP"}


def _addresses(data: bytes, result: dict) -> tuple | None:
    """Return (lower_endpoint, higher_endpoint) so both directions share one key."""
    at = result.get("network_offset")
    if at is None or result.get("transport") not in ("TCP", "UDP"):
        return None
    if result["network"] == "IPv4":
        source, destination = data[at + 12:at + 16], data[at + 16:at + 20]
    elif result["network"] == "IPv6":
        source, destination = data[at + 8:at + 24], data[at + 24:at + 40]
    else:
        return None
    a = (source, result["source_port"])
    b = (destination, result["destination_port"])
    return (a, b) if a <= b else (b, a)


def _payload(data: bytes, result: dict) -> bytes:
    start = result["transport_offset"] + result["transport_header_bytes"]
    end = result["network_offset"] + result["ip_declared_bytes"]
    if result["transport"] == "UDP":
        end = min(end, result["transport_offset"] + result["udp_declared_bytes"])
    return data[start:min(end, len(data))]


def _dns_names(payload: bytes) -> list[str]:
    """Read the question names from a DNS message; labels only, no compression following."""
    if len(payload) < 12:
        return []
    count, names, at = struct.unpack_from("!H", payload, 4)[0], [], 12
    for _ in range(min(count, 8)):
        labels = []
        for _ in range(128):
            if at >= len(payload):
                return names
            length = payload[at]
            if length == 0:
                at += 1
                break
            if length >= 0xC0:  # a pointer: stop, we do not chase it
                at += 2
                break
            labels.append(payload[at + 1:at + 1 + length].decode("latin-1"))
            at += 1 + length
        if labels:
            names.append(".".join(labels))
        at += 4  # question type and class
    return names


def _readable_lines(data: bytes) -> list[str]:
    """Protocol lines and other printable runs worth showing."""
    lines, run = [], bytearray()
    for byte in data[: 1 << 20] + b"\n":
        if 32 <= byte < 127 or byte == 9:
            run.append(byte)
        else:
            text = run.decode("ascii").strip()
            run.clear()
            if len(text) >= 4 and (text.startswith(TEXT_START) or sum(char.isalpha() for char in text) >= 8):
                lines.append(text[:200])
    return lines


def search_capture(data: bytes, extra=(), keys=()) -> dict:
    streams: OrderedDict = OrderedDict()
    names, services, total = [], {}, 0
    summary = {"packets": 0, "payload_packets": 0}
    link_types: set = set()

    def observe(record: dict, link_type: int) -> None:
        nonlocal total
        summary["packets"] += 1
        link_types.add(link_type)
        if summary["packets"] > MAX_PACKETS or total >= MAX_TOTAL_BYTES:
            return
        view = memoryview(data)[record["payload_offset"]:record["payload_offset"] + record["captured_bytes"]]
        result = _Header(view, record["payload_offset"]).decode(link_type)
        key = _addresses(data, result)
        if key is None:
            return
        payload = _payload(data, result)
        if not payload:
            return
        summary["payload_packets"] += 1
        for port in (result["source_port"], result["destination_port"]):
            if port in SERVICE:
                services[SERVICE[port]] = services.get(SERVICE[port], 0) + 1
        if 53 in (result["source_port"], result["destination_port"]) and len(names) < MAX_NAMES:
            names.extend(_dns_names(payload))
        stream = streams.get(key)
        if stream is None:
            if len(streams) >= MAX_STREAMS:
                return
            stream = streams[key] = {"proto": result["transport"], "ports": (key[0][1], key[1][1]), "bytes": bytearray()}
        room = min(MAX_STREAM_BYTES - len(stream["bytes"]), MAX_TOTAL_BYTES - total)
        if room > 0:
            take = payload[:room]
            stream["bytes"] += take
            total += len(take)

    try:
        (inspect_pcapng if data[:4] == b"\x0a\x0d\x0d\x0a" else inspect_pcap)(data, on_packet=observe)
    except (ValueError, struct.error) as exc:
        return {"flags": [], "decoded": [], "texts": [], "facts": [], "notes": [f"The capture is damaged: {exc}"], "limited": True}

    flags, decoded, texts, seen, text_seen = [], [], [], set(), set()

    from .keys import attempts

    def look(label: str, content: bytes) -> None:
        if not content or content in seen:
            return
        seen.add(content)
        blobs = [((), content)]  # also try keys on anything the decoders unpack to, such as base64 of ciphertext

        def collect(path, output):
            if len(output) <= 65536 and len(blobs) < 60:
                blobs.append((path, output))

        rows = [row for row in search_flags(content, extra) if row["confidence"] == "strong"]
        rows += decode_layers(content, extra, on_output=collect)["flags"]
        for row in rows:
            flags.append({**row, "method": f"{label} > {row['method']}" if row["method"] != "plain" else label})
        if keys:
            for path, blob in blobs:
                for method, plain in attempts(blob, keys, ()):
                    where = " > ".join((label, *path, method))
                    flags.extend({**row, "method": where} for row in search_flags(plain, extra) if row["confidence"] == "strong")

    for key, stream in streams.items():
        proto, (port_a, port_b) = stream["proto"], stream["ports"]
        service = SERVICE.get(min(port_a, port_b)) or SERVICE.get(max(port_a, port_b)) or f"port {min(port_a, port_b)}"
        look(f"{proto} {service} stream", bytes(stream["bytes"]))
        if 53 not in (port_a, port_b) and len(texts) < MAX_TEXTS:
            lines = _readable_lines(bytes(stream["bytes"]))
            signature = tuple(lines[:8])
            if lines and signature not in text_seen:
                text_seen.add(signature)
                texts.append((f"{proto} {service} stream", lines[:8]))

    if names:
        kept = list(OrderedDict.fromkeys(names))
        look("DNS names", (" ".join(kept)).encode())
        odd = [name for name in kept if len(name.split(".")[0]) >= 12 or any(char.isdigit() for char in name.split(".")[0]) and len(name.split(".")[0]) >= 8]
        domains = OrderedDict.fromkeys(".".join(name.split(".")[-2:]) for name in kept)
        if odd:
            texts.insert(0, ("DNS queries", [f"{len(kept)} names under {', '.join(list(domains)[:4])}", *odd[:7]]))

    best, _ = merge_flags(flags)
    facts = []
    if names:
        facts.append(f"{len(set(names))} DNS names, {sum(1 for name in set(names) if len(name.split('.')[0]) >= 12 or (any(c.isdigit() for c in name.split('.')[0]) and len(name.split('.')[0]) >= 8))} of them odd")
    notes = []
    if summary["packets"] > MAX_PACKETS or total >= MAX_TOTAL_BYTES:
        notes.append("The capture is large: only its first part was searched.")
    if link_types - {1, 101, 113, 228, 229, 276}:
        notes.append("Some packets are not IP traffic (for example STP, ARP or USB); their contents were not searched.")
    return {"flags": best, "decoded": decoded, "texts": texts[:MAX_TEXTS], "facts": facts, "notes": notes,
            "limited": bool(notes), "services": services}

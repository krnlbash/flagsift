"""Searching capture files: streams, DNS names, fragments, and no false flags on ordinary traffic."""

import base64
import contextlib
import io
import random
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift.capture import search_capture  # noqa: E402
from flagsift.cli import main  # noqa: E402

FLAG = "flag{made_up_in_the_wire}"


def ipv4(protocol, src, dst, payload):
    header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0, src, dst))
    return bytes(header) + payload


def udp(src_port, dst_port, body):
    return ipv4(17, b"\x0a\0\0\1", b"\x0a\0\0\2", struct.pack("!HHHH", src_port, dst_port, 8 + len(body), 0) + body)


def tcp(src_port, dst_port, body):
    return ipv4(6, b"\x0a\0\0\1", b"\x0a\0\0\2", struct.pack("!HHIIBBHHH", src_port, dst_port, 0, 0, 0x50, 0x18, 0, 0, 0) + body)


def ether(payload):
    return b"\xff\xff\xff\xff\xff\xff\x02\0\0\0\0\1\x08\x00" + payload


def pcap(frames, nano=False, linktype=1):
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
    for frame in frames:
        out += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
    return bytes(out)


def dns_query(name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)


def found(data, extra=("flag",), keys=()):
    return {row["text"]: row["method"] for row in search_capture(data, extra, keys)["flags"]}


class CaptureTests(unittest.TestCase):
    def test_flag_in_a_plaintext_tcp_stream(self):
        frames = [ether(tcp(50000, 80, f"GET /?x={FLAG} HTTP/1.1\r\nHost: a\r\n\r\n".encode()))]
        self.assertIn(FLAG, found(pcap(frames)))

    def test_dns_exfil_sequence_hex(self):
        payload = FLAG.encode().hex()
        frames = [ether(udp(40000 + n, 53, dns_query(f"{n:03d}-{payload[at:at + 8]}.x.evil.example")))
                  for n, at in enumerate(range(0, len(payload), 8))]
        frames += [ether(udp(1, 53, dns_query(d))) for d in ("google.com", "github.com", "cloudflare.com")]
        self.assertIn(FLAG, found(pcap(frames)))

    def test_fragments_over_udp(self):
        packed = base64.b64encode(FLAG.encode()).decode()
        parts = [packed[i:i + 6] for i in range(0, len(packed), 6)]
        frames = [ether(udp(14550, 40000, f"[{n + 1}/{len(parts)}]:{part}".encode())) for n, part in enumerate(parts)]
        self.assertIn(FLAG, found(pcap(frames)))

    def test_ftp_password_is_shown(self):
        frames = [ether(tcp(50000, 21, b"USER bob\r\n")), ether(tcp(50000, 21, b"PASS s3cr3t-h3re\r\n"))]
        result = search_capture(pcap(frames))
        lines = [line for _, block in result["texts"] for line in block]
        self.assertTrue(any("PASS s3cr3t-h3re" in line for line in lines))

    def test_aes_over_the_wire_with_a_key(self):
        from flagsift.keys import _encrypt, _expand, _xor
        key = b"0123456789abcdef"
        plain = FLAG.encode()
        padded = plain + bytes([16 - len(plain) % 16]) * (16 - len(plain) % 16)
        schedule, previous, cipher = _expand(key), bytes(16), b""
        for at in range(0, len(padded), 16):  # AES-CBC encrypt to build the wire ciphertext
            previous = _encrypt(_xor(padded[at:at + 16], previous), schedule)
            cipher += previous
        frames = [ether(tcp(50000, 9999, base64.b64encode(cipher)))]  # wire carries base64(AES-CBC ciphertext)
        self.assertIn(FLAG, found(pcap(frames), keys=("0123456789abcdef",)))
        self.assertEqual(found(pcap(frames), keys=("wrongkey00000000",)), {})

    def test_ordinary_traffic_has_no_flag(self):
        chooser = random.Random(3)
        frames = []
        for _ in range(200):
            frames.append(ether(udp(chooser.randrange(1024, 65000), 53, dns_query(chooser.choice(("google.com", "cdn.example.net", "api.service.io", "mail.company.org"))))))
            frames.append(ether(tcp(chooser.randrange(1024, 65000), 443, chooser.randbytes(chooser.randrange(0, 200)))))
            frames.append(ether(tcp(chooser.randrange(1024, 65000), 80, f"GET /page{chooser.randrange(99)} HTTP/1.1\r\nHost: shop.example.com\r\n\r\n".encode())))
        self.assertEqual(found(pcap(frames)), {})

    def test_pcapng_and_damage_never_raise(self):
        chooser = random.Random(5)
        good = pcap([ether(tcp(50000, 80, f"x {FLAG}".encode()))])
        for _ in range(120):
            data = bytearray(good[:chooser.randrange(24, len(good) + 1)])
            for _ in range(5):
                data[chooser.randrange(len(data))] = chooser.randrange(256)
            search_capture(bytes(data))
        search_capture(b"\x0a\x0d\x0d\x0a" + chooser.randbytes(400))

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "c.pcap")
            payload = FLAG.encode().hex()
            frames = [ether(udp(40000 + n, 53, dns_query(f"{n:03d}-{payload[at:at + 8]}.x.evil.example")))
                      for n, at in enumerate(range(0, len(payload), 8))]
            path.write_bytes(pcap(frames))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([str(path)])
            self.assertEqual(code, 0)
            self.assertIn(FLAG, out.getvalue())


if __name__ == "__main__":
    unittest.main()

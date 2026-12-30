"""First look at any challenge file: what it is, which category it suggests, and where to start.

Descriptions come from file structure and names. A category is an estimate, not a verdict.
"""

from __future__ import annotations

import json
import re
import struct
import zipfile
from collections import Counter

from .elf import read_elf
from .english import coincidence, letters, score
from .forensics import inspect_pcap
from .packets import PacketSummary
from .pcapng import inspect_pcapng
from .pe import PEImage
from .ziplayout import locate_archives

CATEGORIES = {"pwn": "pwn (binary exploitation)", "re": "reverse engineering", "crypto": "crypto", "forensics": "forensics",
              "stego": "steganography / forensics", "web": "web", "blockchain": "blockchain / smart contract", "misc": "misc"}

# offset, bytes, type, description, category
SIGNATURES = (
    (0, b"\x7fELF", "elf", "Linux program", "re"), (0x202, b"HdrS", "kernel", "Linux kernel image", "pwn"),
    (0, b"070701", "cpio", "cpio archive, often a Linux initramfs", None), (0, b"070702", "cpio", "cpio archive, often a Linux initramfs", None),
    (0, b"\x89PNG\r\n\x1a\n", "png", "PNG image", "stego"),
    (0, b"\xff\xd8\xff", "jpeg", "JPEG image", "stego"), (0, b"GIF8", "gif", "GIF image", "stego"),
    (0, b"BM", "bmp", "BMP image", "stego"), (0, b"II*\0", "tiff", "TIFF image", "stego"), (0, b"MM\0*", "tiff", "TIFF image", "stego"),
    (8, b"WEBP", "webp", "WebP image", "stego"), (8, b"WAVE", "wav", "WAV audio", "stego"),
    (0, b"ID3", "mp3", "MP3 audio", "stego"), (0, b"fLaC", "flac", "FLAC audio", "stego"), (0, b"OggS", "ogg", "Ogg audio", "stego"),
    (0, b"MThd", "midi", "MIDI music", "stego"), (4, b"ftyp", "mp4", "MP4 video", "stego"),
    (0, b"%PDF-", "pdf", "PDF document", "forensics"), (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "old Office document or installer", "forensics"),
    (0, b"PK\x03\x04", "zip", "ZIP archive", None), (0, b"PK\x05\x06", "zip", "empty ZIP archive", None),
    (0, b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive", None), (0, b"Rar!\x1a\x07", "rar", "RAR archive", None),
    (0, b"\x1f\x8b\x08", "gzip", "gzip compressed data", None), (0, b"BZh", "bzip2", "bzip2 compressed data", None),
    (0, b"\xfd7zXZ\0", "xz", "xz compressed data", None), (257, b"ustar", "tar", "tar archive", None),
    (0, b"\xd4\xc3\xb2\xa1", "pcap", "network capture", "forensics"), (0, b"\xa1\xb2\xc3\xd4", "pcap", "network capture", "forensics"),
    (0, b"\x4d\x3c\xb2\xa1", "pcap", "network capture", "forensics"), (0, b"\xa1\xb2\x3c\x4d", "pcap", "network capture", "forensics"),
    (0, b"\x0a\x0d\x0d\x0a", "pcapng", "network capture", "forensics"),
    (0, b"SQLite format 3\0", "sqlite", "SQLite database", "forensics"), (0, b"EMiL", "memory", "Linux memory dump (LiME)", "forensics"),
    (0, b"MDMP", "minidump", "Windows crash dump", "forensics"), (0, b"PAGEDU", "memory", "Windows memory dump", "forensics"),
    (0, b"ElfFile\0", "evtx", "Windows event log", "forensics"), (0, b"regf", "registry", "Windows registry hive", "forensics"),
    (0, b"L\0\0\0\x01\x14\x02\0", "lnk", "Windows shortcut", "forensics"), (0, b"LUKS\xba\xbe", "luks", "encrypted disk (LUKS)", "forensics"),
    (0, b"hsqs", "squashfs", "SquashFS file system, often firmware", "forensics"), (3, b"NTFS    ", "disk", "NTFS disk image", "forensics"),
    (0x438, b"\x53\xef", "disk", "Linux ext disk image", "forensics"), (54, b"FAT", "disk", "FAT disk image", "forensics"),
    (82, b"FAT32", "disk", "FAT32 disk image", "forensics"), (0x8001, b"CD001", "iso", "CD/DVD image", "forensics"),
    (0, b"EVF\x09\x0d\x0a\xff\0", "ewf", "forensic disk image (E01)", "forensics"), (0, b"QFI\xfb", "vmdisk", "QEMU disk image (qcow2)", "forensics"),
    (0, b"KDMV", "vmdisk", "VMware disk image", "forensics"), (0, b"vhdxfile", "vmdisk", "Hyper-V disk image", "forensics"),
    (0, b"conectix", "vmdisk", "Hyper-V disk image", "forensics"), (0x40, b"\x7f\x10\xda\xbe", "vmdisk", "VirtualBox disk image", "forensics"),
    (0, b"\0asm", "wasm", "WebAssembly module", "re"), (0, b"\xca\xfe\xba\xbe", "class", "Java class or macOS universal program", "re"),
    (0, b"dex\n", "dex", "Android bytecode", "re"), (0, b"\xcf\xfa\xed\xfe", "macho", "macOS program", "re"),
    (0, b"\x1bLua", "luac", "compiled Lua script", "re"), (0, b"!<arch>\n", "ar", "static library or Debian package", "re"),
    (0, b"\x89HDF", "hdf5", "HDF5 data, often a machine-learning model", "misc"),
    (0, b"-----BEGIN PGP", "pgp", "PGP message or key", "crypto"), (0, b"Salted__", "openssl", "OpenSSL password-encrypted data", "crypto"),
)

DIRECTIONS = {
    "png": ["Look at the picture at full size. Check the corners and any QR code or strange stripe.", "Check metadata with exiftool, then hidden bit planes with zsteg or StegSolve."],
    "jpeg": ["Look at the picture. Search for the original online: differences may matter.", "Check metadata with exiftool, then steghide for data hidden with a password."],
    "gif": ["Step through the frames one by one; a frame may flash by too fast to see."],
    "bmp": ["Look at the picture, then check bit planes with zsteg or StegSolve.", "If it will not open, compare the width and height in the header with the file size."],
    "wav": ["Listen to it, then open the spectrogram in Audacity or Sonic Visualiser: text is often drawn there.", "Beeps may be Morse or phone tones. Warbling noise may be an SSTV picture."],
    "pdf": ["Select all text to reveal hidden words, and check attachments and layers.", "Inspect its objects with pdfinfo, pdfimages and qpdf."],
    "ole": ["Check for macros with olevba, then look at the embedded objects."],
    "archive": ["Unpack it and run flagsift on the folder.", "If it asks for a password, look for one in the task text, comments or nearby files."],
    "disk": ["List partitions with mmls, then browse files with fls or Autopsy. Include deleted files.", "Or mount a copy read-only and check home folders, shell history and logs."],
    "ewf": ["Open it in Autopsy, or expose it as a raw disk with ewfmount.", "Browse its files, including deleted ones, with fls."],
    "vmdisk": ["Convert a copy to a raw disk with qemu-img convert -O raw, then browse it with fls or Autopsy."],
    "raw": ["Try Volatility 3 first: start with the system info, process list and command lines.",
            "If it is not a memory dump, treat it as a disk image, or import it as raw audio in Audacity."],
    "encrypted": ["Look for the script, key or password that made it in the same challenge.", "Compare its size with block sizes of 16 and with the key size: that hints at the cipher."],
    "kernel": ["Unpack the initramfs and look for a .ko module: the bug is usually there.", "Check the start script for the kernel protections that are turned on."],
    "cpio": ["Unpack a copy with cpio -idm, then look for a .ko module, the init script and custom programs."],
    "iso": ["Mount it read-only and run flagsift on the contents."],
    "memory": ["Use Volatility 3. Start with the system info, process list and command lines.", "Then check open files, clipboard and browser data for the suspicious process."],
    "minidump": ["Search its strings first, then open it in WinDbg."],
    "evtx": ["Read it with evtx_dump or Event Viewer. Start with logons, new services and PowerShell events."],
    "registry": ["Open it with RegRipper or Registry Explorer. Check run keys and recently used files."],
    "lnk": ["Read its target and arguments: they are stored as text, often UTF-16. flagsift inspect FILE --strings shows them.", "Decode any long argument without running the shortcut."],
    "sqlite": ["Open it with sqlite3 and run .tables, then .schema.", "Deleted rows can remain in the file, so search its strings too."],
    "luks": ["Find the passphrase or key file elsewhere in the challenge before trying to open it."],
    "squashfs": ["Unpack it with unsquashfs, then check /etc, web files and custom programs."],
    "wasm": ["Convert it to readable text with wasm2wat or wasm-decompile, then find the exported check function."],
    "class": ["Decompile it with CFR, jadx or IntelliJ, and start from main."],
    "dex": ["Open it in jadx and start from the main activity."],
    "macho": ["Open it in Ghidra or Hopper and start from main."], "luac": ["Decompile it with unluac or luadec."],
    "pgp": ["Look for the matching private key and its passphrase."],
    "openssl": ["Look for the password and cipher name in the task or scripts, then use openssl enc -d."],
    "other_media": ["Play or view it, check its metadata with exiftool, and look for data after its normal end."],
    "unknown": ["The type is not recognised. Compare the first bytes with a file signature list; the header may be damaged.",
                "If the bytes look random, it is probably encrypted or compressed: look for a key or a script that made it."],
}
for _alias, _kind in {"7z": "archive", "rar": "archive", "tar": "archive", "gzip": "archive", "bzip2": "archive", "xz": "archive",
                      "ar": "archive", "mp3": "wav", "flac": "wav", "ogg": "wav", "midi": "other_media", "mp4": "other_media",
                      "tiff": "png", "webp": "png", "hdf5": "unknown"}.items():
    DIRECTIONS.setdefault(_alias, DIRECTIONS[_kind])

LANGUAGES = ((".py", "Python"), (".sage", "Sage"), (".php", "PHP"), (".js", "JavaScript"), (".mjs", "JavaScript"), (".ts", "JavaScript"), (".c", "C"), (".h", "C"),
             (".cpp", "C"), (".cc", "C"), (".sol", "Solidity"), (".java", "Java"), (".go", "Go"), (".rs", "Rust"), (".rb", "Ruby"),
             (".sh", "shell"), (".ps1", "PowerShell"), (".html", "HTML"), (".htm", "HTML"), (".sql", "SQL"), (".s", "assembly"), (".asm", "assembly"), (".cs", "C#"))

# languages (None = any), pattern, category, what was seen, where to look
SOURCE_RULES = (
    (("Python", "Sage"), r"\bflask\b|\bdjango\b|\bfastapi\b|\bbottle\b", "web", "Python web application", "List the routes and note which ones use request data."),
    (("JavaScript",), r"require\(['\"]express|from ['\"]express|\bapp\.(?:get|post)\(", "web", "Node.js web application", "List the routes and note which ones use request data."),
    (("PHP",), r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b", "web", "PHP that reads user input", "Follow each $_GET, $_POST and $_COOKIE value to where it is used."),
    (("Java",), r"springframework|javax\.servlet|jakarta\.servlet|@(?:Get|Post|Request)Mapping", "web", "Java web application", "List the mapped paths and note which ones use request data."),
    (("Go",), r"\"net/http\"|gin-gonic|labstack/echo|gofiber", "web", "Go web application", "List the handlers and note which ones use request data."),
    (("Ruby",), r"\bsinatra\b|\brails\b|ActionController", "web", "Ruby web application", "List the routes and note which ones use params."),
    (("C#",), r"AspNetCore|\bSystem\.Web\b", "web", "ASP.NET web application", "List the controllers and note which ones use request data."),
    (("Ruby",), r"\bERB\.new\(", "web", "renders a template from a string", "Check whether your input reaches the template text (template injection)."),
    (("Python",), r"render_template_string\(", "web", "renders a template from a string", "Check whether your input reaches the template text (template injection)."),
    (("PHP",), r"\bunserialize\(", "web", "PHP unserialize", "Check which classes can be created from your input (object injection)."),
    (("Python",), r"\bpickle\.loads?\(|\byaml\.load\(", "web", "loads pickle or YAML objects", "Check whether you control that data (unsafe deserialisation)."),
    (("PHP",), r"\b(?:include|require)(?:_once)?\s*\(?\s*\$", "web", "includes a file from a variable", "Check whether you control the path (file inclusion)."),
    (("Python", "PHP", "JavaScript", "Java", "Ruby", "Go"), r"(?i)(?:select|insert|update|delete)\s[^;\n]{0,120}(?:['\"]\s*[+.%]|\{\w|\$\w)", "web", "builds SQL from strings", "Check whether your input reaches the query (SQL injection)."),
    (("Python", "PHP", "JavaScript", "Ruby"), r"os\.system\(|shell=True|\bshell_exec\(|\bpassthru\(|child_process", "web", "runs shell commands", "Check whether your input reaches the command (command injection)."),
    (("Python", "JavaScript"), r"(?i)\bjwt\b|jsonwebtoken", "web", "uses JWT tokens", "Check how the token is verified and where its secret comes from."),
    (("PHP",), r"[^=!]==[^=]", "web", "loose == comparisons in PHP", "Check whether type juggling can satisfy a comparison."),
    (("Python",), r"\b(?:exec|eval)\s*\([^\n]{0,80}(?:b64decode|decompress|marshal|fromhex|unhexlify)|\bmarshal\.loads", "re", "hides code and runs it", "Print each hidden layer instead of running it."),
    (("JavaScript", "HTML"), r"_0x[0-9a-f]{4,}|eval\(function\(p,a,c,k", "re", "obfuscated JavaScript", "Format it, rename the variables and find the check. A deobfuscator saves time."),
    (("JavaScript", "HTML"), r"\bWebAssembly\.", "re", "loads WebAssembly", "See which exported functions the page calls: the check is probably in the .wasm file."),
    (("shell",), r"qemu-system", "pwn", "starts a virtual machine", "Read its options: they show the kernel protections (smep, smap, kaslr, pti)."),
    (("shell",), r"\beval\s+[\"']?\$", "misc", "evaluates shell input", "Check what is filtered and which commands remain (shell jail)."),
    (("Python", "Sage"), r"Crypto\.|\bAES\b|long_to_bytes|bytes_to_long|getPrime|\bpow\([^)]*,[^)]*,", "crypto", "cryptography code", "Read how the key and output are made, then list what you are given and what is reused."),
    (("Python",), r"MODE_ECB", "crypto", "AES in ECB mode", "Equal blocks encrypt equally. See whether you can submit chosen text."),
    (("Python",), r"MODE_CBC", "crypto", "AES in CBC mode", "Check for padding errors, reused IVs and editable ciphertext."),
    (("Python",), r"MODE_(?:CTR|GCM|OFB)", "crypto", "AES in a stream mode", "Check whether a nonce or counter is reused."),
    (("Python", "Sage"), r"(?m)^\s*(?:import random|from random import)|\brandom\.(?:randint|getrandbits|seed)\(", "crypto", "non-cryptographic random numbers", "Check whether the seed or enough outputs are known to predict it."),
    (("Python", "Sage"), r"EllipticCurve|\bGF\(|discrete_log", "crypto", "elliptic curves or finite fields", "Check the curve or group order for small factors and special cases."),
    (("Python", "Sage"), r"[\w)\]]\s*\^=?\s*[\w(]", "crypto", "XORs values", "Work out the key length and which plain text you already know."),
    (("Python", "Sage"), r"\bhashlib\.|\bhmac\.", "crypto", "uses hashes", "Check what is hashed, and whether you can guess or extend it."),
    (("Python",), r"\b(?:eval|exec)\((?![^\n]{0,80}(?:b64decode|decompress|marshal|fromhex|unhexlify))", "misc", "evaluates Python code", "Check whether your input reaches it and what is filtered (Python jail)."),
    (("C",), r"\bgets\s*\(|\bstrcpy\s*\(|\bscanf\s*\(\s*\"%s\"", "pwn", "unbounded input copy in C", "Compare the buffer size with the input length (buffer overflow)."),
    (("C",), r"\bprintf\s*\(\s*[A-Za-z_]\w*\s*\)", "pwn", "printf with a variable format", "Check whether you control the format text (format string)."),
    (("C",), r"\bfree\s*\(", "pwn", "manual heap management", "Check whether freed pointers are used or freed again."),
    (("Solidity",), r"\bcontract\b", "blockchain", "smart contract", "Find the win condition (often isSolved), then check access control, external calls and arithmetic."),
    (("HTML", "JavaScript"), r"innerHTML|document\.write\(|\beval\(", "web", "writes or runs dynamic page content", "Check whether your input reaches it (cross-site scripting)."),
    (("PowerShell", "shell"), r"(?i)frombase64string|base64 -d|-enc\b", "forensics", "decodes hidden script text", "Decode each layer without running it."),
)
GOAL_WORDS = re.compile(r"win|winner|\w*shell|backdoor|secret|hidden|flag(?!s$)\w*|\w*flag")
LEAD_WORDS = re.compile(r"vuln\w*|admin|check\w*|verif\w*|valid\w*|(?:de|en)(?:crypt|code)\w*|passw\w*|licen[cs]e|unlock|serial")
READS = {"read", "fgets", "gets", "getline", "getchar", "getc", "fgetc", "fread", "recv", "scanf", "__isoc99_scanf", "__isoc23_scanf",
         "__read_chk", "__fgets_chk", "__fread_chk", "__recv_chk"}
PWN_START = ["Run it in a VM and send long and odd input to see how it fails.", "Decompile it in Ghidra and list every place it reads input."]
# Used only when the content has no known signature.
NAMED = (((".mem", ".vmem", ".lime"), "memory", "memory dump", "forensics"), ((".raw", ".dmp"), "raw", "memory dump or raw image", "forensics"),
         ((".dd", ".img", ".001"), "disk", "disk image", "forensics"), ((".enc", ".aes", ".crypt", ".encrypted", ".cipher"), "encrypted", "encrypted data", "crypto"))
PROJECT_FILES = {"requirements.txt", "gemfile", "gemfile.lock", "go.mod", "go.sum", "composer.lock", "package-lock.json", "yarn.lock", "pom.xml",
                 "build.gradle", "cargo.toml", "cargo.lock", "foundry.toml", "tsconfig.json"}
UNBOUNDED = {"gets": "gets reads without a length limit", "strcpy": "strcpy copies without a limit", "strcat": "strcat appends without a limit",
             "sprintf": "sprintf writes without a limit", "__isoc99_scanf": "scanf reads input; check its format and sizes", "scanf": "scanf reads input; check its format and sizes",
             "__isoc23_scanf": "scanf reads input; check its format and sizes"}
PORTS = {20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
         443: "HTTPS", 445: "SMB", 502: "Modbus", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5353: "mDNS", 5432: "PostgreSQL", 6379: "Redis", 8000: "HTTP", 8080: "HTTP"}
PROTOCOL_HINTS = {
    "HTTP": "HTTP: use File > Export Objects > HTTP, then read the requests and form data.",
    "HTTPS": "HTTPS is encrypted: look for a TLS key log file or private key in the challenge.",
    "DNS": "DNS: check for long or odd host names, which can carry data.",
    "FTP": "FTP is plain text: follow the control stream for logins and FTP data for files.",
    "Telnet": "Telnet is plain text: follow the stream to read the whole session.",
    "SMTP": "SMTP: follow the stream for messages and attachments.",
    "SMB": "SMB: use File > Export Objects > SMB for transferred files.",
}


def _view(kind, what, category=None, facts=(), directions=()):
    return {"type": kind, "what": what, "category": category, "facts": list(facts), "directions": list(dict.fromkeys(directions))}


def detect(data: bytes) -> tuple[str, str, str | None] | None:
    for offset, magic, kind, what, category in SIGNATURES:
        if data[offset:offset + len(magic)] == magic:
            if kind == "bmp" and (len(data) < 30 or struct.unpack_from("<I", data, 14)[0] not in (12, 40, 52, 56, 108, 124)):
                continue
            return kind, what, category
    if data[:2] == b"MZ":
        return "pe", "Windows or DOS program", "re"
    if len(data) > 16 and data[2:4] == b"\r\n" and data[4:8] in (b"\0\0\0\0", b"\1\0\0\0", b"\3\0\0\0") and not data[:2].isalnum():
        return "pyc", "compiled Python file", "re"
    if len(data) >= 1024 and data[510:512] == b"\x55\xaa" and any(data[446 + 16 * i] in (0, 0x80) and data[450 + 16 * i] for i in range(4)):
        return "disk", "disk image with partitions", "forensics"
    return None


def _packer(data: bytes) -> tuple[str, str] | None:
    if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
        return "packed with UPX", "Unpack it first: upx -d on a copy."
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data:
        return "Python program bundled with PyInstaller", "Extract the Python files with pyinstxtractor, then decompile the main one."
    return None


def _leads(names) -> tuple[list[str], list[str]]:
    """Function names that look like the goal (win, print_flag), and others worth reading (check_key)."""
    goals, others = [], []
    for name in names:
        if name.startswith("_") or "::" in name or len(name) >= 40:
            continue
        words = re.findall(r"[a-z]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower())
        if any(LEAD_WORDS.fullmatch(word) for word in words):
            others.append(name)  # check_flag is a check, not the goal
        elif any(GOAL_WORDS.fullmatch(word) for word in words):
            goals.append(name)
    return goals, others


def _library(elf: dict, data: bytes, where: str) -> dict | None:
    """Describe files that support a program instead of being the target."""
    exports, soname = set(elf["exports"]), elf["soname"] or ""
    if elf["type"] == "object":
        if b"vermagic=" in data:
            return _view("elf", f"Linux kernel module, {where}", "pwn", [], ["Find its device, then read its open, read, write and ioctl handlers in Ghidra.",
                                                                              "Check how it handles sizes and pointers that come from the user."])
        return _view("elf", f"object file, {where}", "re", [], ["Open it in Ghidra: its function names are usually still there."])
    if {"__libc_start_main", "system"} <= exports:
        banner = re.search(rb"GNU C Library \(([^)\n]{1,80})\) \w+ release version (\d[\d.]*\d)", data)
        view = _view("elf", f"C library (libc), {where}", "pwn", [f"version {banner[2].decode()} ({banner[1].decode('ascii', 'replace')})"] if banner else [],
                     ["Run the program with this libc, so that addresses match the server.", "Take offsets from this file, not from your own system."])
    elif soname.startswith("ld-") or "_dl_mcount" in exports:
        view = _view("elf", f"dynamic loader (ld.so), {where}", "pwn", [], ["It belongs to the supplied libc: use both when you run the program."])
    elif elf["type"] == "shared":
        view = _view("elf", f"shared library, {where}", "re", [], ["Find what loads it and which functions it exports, then open it in Ghidra."])
    else:
        return None
    view["role"] = "library"
    return view


def program(data: bytes) -> dict:
    try:
        elf = read_elf(data)
    except ValueError as exc:
        return _view("elf", f"damaged Linux program ({exc})", "re", [], ["Repair the ELF header first; compare it with a working program."])
    where = f"{elf['bits']}-bit {elf['machine']}"
    if elf["type"] == "core dump":
        return _view("elf", f"core dump of a crashed program, {where}", "forensics", [], ["Open it in gdb with the original program and look at the backtrace and memory."])
    library = _library(elf, data, where)
    if library:
        return library
    packer = _packer(data)
    if packer:
        return _view("elf", f"Linux program, {where}, {packer[0]}", "re", [], [packer[1], "Then run flagsift on the result."])

    # A static program contains its own libc, so most of its function names say nothing.
    own = set() if elf["static"] else set(elf["functions"])
    names = set(elf["imports"]) | own | (set(elf["functions"]) & {"gets", "setvbuf", "alarm", "ptrace"} if elf["static"] else set())
    unknown = elf["static"] and elf["stripped"]
    facts = ["protections: " + ", ".join(("NX " + {"not executable": "on", "executable": "off (executable stack)", None: "unknown"}[elf["stack"]],
                                          "stack canary" if elf["canary"] else "canary unknown" if unknown else "no stack canary seen",
                                          "PIE" if elf["pie"] else "no PIE (fixed addresses)", f"{elf['relro']} RELRO"))]
    pwn = 3 * (elf["stack"] == "executable") + (not elf["canary"] and not unknown) + (not elf["pie"])
    rev, steps = 0, []
    if elf["stripped"]:
        facts.append("symbols removed")
        rev += 1
    language = "Go" if any("gopclntab" in name for name in elf["sections"]) else "Rust" if b"/rustc/" in data else None
    if elf["static"]:
        facts.append("statically linked")
        pwn += 2 * (language is None)
    if language:
        facts.append(f"written in {language}")
        rev += 2
        steps.append("Go programs contain a lot of library code: start from main.main." if language == "Go" else
                     "Rust programs contain a lot of library code: search for the program's own module name.")
    risky = [name for name in UNBOUNDED if name in names]
    facts += [UNBOUNDED[name] for name in risky[:3]]
    pwn += 4 * ("gets" in risky) + len(risky)
    goals, others = _leads(sorted(own))
    if goals or others:
        facts.append("functions to look at: " + ", ".join((goals + others)[:6]))
        pwn += 2 * bool(goals)
        rev += 2 * bool(others)
    compares = names & {"strcmp", "strncmp", "memcmp", "strstr"}
    rev += 2 * bool(compares) + 3 * ("ptrace" in names)
    if "ptrace" in names:
        facts.append("uses ptrace, a common debugger check")
    # Texts from the C library, such as "Permission denied", are not a verdict on your input.
    verdict = re.search(rb"(?i)\b(?:wrong(?! medium| type for| elf class)|correct|incorrect|(?<!permission )denied|nope|congrat\w*|try again|well done|good job"
                        rb"|access granted|invalid (?:key|password|flag|license))\b", data)
    if verdict:
        facts.append("prints a right/wrong style message")
        rev += 3
    if names & {"setvbuf", "setbuf", "alarm"}:
        facts.append("sets up its output or a timer like a network service")
        pwn += 3
    if names & {"system", "execve"}:
        facts.append("can start other programs (system or execve)")
    if {"malloc", "free"} <= names:
        facts.append("uses the heap (malloc and free)")
    # Input without any sign of an answer check: the input handling itself is the likely target.
    pwn += 2 * bool(names & READS and not (compares or verdict or others or "ptrace" in names))
    category = "pwn" if pwn > rev + 1 else "re"
    if category == "pwn":
        if risky:
            steps.append(f"Find each call to {', '.join(risky[:3])} and compare the buffer size with what it accepts.")
        if goals:
            steps.append(f"Check what reaches {goals[0]}. An unused function is often the goal.")
        if elf["stack"] == "executable":
            steps.append("The stack is executable, which hints at supplying your own code.")
        steps += PWN_START
    else:
        steps.append(f"Open it in Ghidra and start with {(others + goals)[0]}." if goals or others else
                     "Open it in Ghidra. Find the success or failure message and work back to the check.")
        if compares:
            steps.append("It compares text or memory: in a VM, ltrace or a debugger can show both sides.")
        if "ptrace" in names:
            steps.append("Expect different behaviour under a debugger.")
    view = _view("elf", f"Linux program, {where}", category, facts, steps)
    view["maybe_also"] = ("re" if category == "pwn" else "pwn") if abs(pwn - rev) <= 2 else None
    return view


def windows_program(data: bytes) -> dict:
    try:
        image = PEImage(data)
        header, layout = image.header(), image.layout()
    except (ValueError, struct.error):
        return _view("pe", "DOS program or damaged Windows program", "re", [], ["Check the header at the offset stored at 0x3c, then try a disassembler."])
    modules = []
    try:
        modules = [row["dll"]["text"] for row in image.imports()["modules"]]
    except (ValueError, struct.error, KeyError):
        pass
    facts = []
    packer = _packer(data)
    if packer:
        return _view("pe", f"Windows program, {packer[0]}", "re", [], [packer[1], "Then run flagsift on the result."])
    dotnet = any("mscoree" in name.lower() for name in modules) or b"BSJB" in data
    what = ".NET program" if dotnet else "Windows program"
    if modules:
        facts.append("uses " + ", ".join(modules[:6]))
    tail = layout.get("trailing_data", {}).get("unclassified_bytes", 0)
    if tail:
        facts.append(f"{tail} extra bytes after its last section")
    steps = ["Open it in ILSpy or dnSpy: .NET decompiles to nearly the original source."] if dotnet else [
        "Open it in Ghidra or IDA. Search for the messages it shows and work back to the check."]
    if any("ws2_32" in name.lower() or "wininet" in name.lower() for name in modules):
        steps.append("It uses the network: note the addresses and protocol before running anything.")
    steps.append("Run it only in a VM. x64dbg helps you stop at the comparison.")
    return _view("pe", f"{what} ({header.get('optional_header', 'PE')})", "re", facts, steps)


def capture(data: bytes, kind: str) -> dict:
    summary = PacketSummary(data)
    try:
        structure = (inspect_pcap if kind == "pcap" else inspect_pcapng)(data, on_packet=summary.observe)
    except (ValueError, struct.error) as exc:
        return _view(kind, "damaged network capture", "forensics", [str(exc)], ["Try repairing it with pcapfix, then open it in Wireshark."])
    _, found, _ = summary.finish(structure)
    facts = [f"{found['packet_records_available']} packets"]
    links = {row["link_type"] for row in found["link_types"]}
    services: Counter = Counter()
    unusual: Counter = Counter()
    for row in found["port_pairs"]:
        port = min(row["source_port"], row["destination_port"])
        named = PORTS.get(port) or PORTS.get(max(row["source_port"], row["destination_port"]))
        (services if named else unusual)[named or f"{row['transport']} port {port}"] += row["packets"]
    if found["transport_counts"]:
        facts.append("transport: " + ", ".join(f"{name} {count}" for name, count in Counter(found["transport_counts"]).most_common()))
    if services:
        facts.append("likely services: " + ", ".join(f"{name} ({count})" for name, count in services.most_common(6)))
    if unusual:
        facts.append("other traffic: " + ", ".join(f"{name} ({count})" for name, count in unusual.most_common(3)))
    steps = []
    if links & {189, 220, 249}:
        facts.append("USB traffic, not a network")
        steps.append("USB: work out the device type. Keyboards and mice send small, regular reports you can decode.")
    if links & {105, 127}:
        facts.append("Wi-Fi traffic")
        steps.append("Wi-Fi: check for a WPA handshake and a network name in the beacons.")
    if not found["transport_counts"]:
        facts.append("no TCP or UDP traffic that flagsift can read")
        steps.append("Look below the IP level: ARP, spanning tree (STP), VLAN and CDP. Check which device sends something the others do not.")
    steps += [PROTOCOL_HINTS[name] for name, _ in services.most_common() if name in PROTOCOL_HINTS][:3]
    if found["transport_counts"].get("ICMP", 0) >= 4:
        steps.append("ICMP: ordinary pings carry fixed filler, so check the data field for anything else.")
    if unusual:
        steps.append(f"Follow the {unusual.most_common(1)[0][0]} stream: custom services often carry the challenge.")
    steps.append("In Wireshark, start with Statistics > Protocol Hierarchy and Conversations.")
    return _view(kind, "USB capture" if links & {189, 220, 249} else "network capture", "forensics", facts, steps)


def archive(data: bytes) -> dict:
    try:
        located = locate_archives(data)["archives"]
    except (ValueError, struct.error, zipfile.BadZipFile):
        located = []
    infos = [info for item in located for info in item.infos]
    names = [info.filename for info in infos if not info.is_dir()]
    lowered = {name.lower() for name in names}
    locked = sum(bool(info.flag_bits & 1) for info in infos)
    if "androidmanifest.xml" in lowered:
        return _view("zip", "Android app (APK)", "re", [f"{len(names)} files"], ["Open it in jadx. Read the manifest, then the main activity.", "Check assets, resources and native libraries for the real check."])
    if "meta-inf/manifest.mf" in lowered:
        return _view("zip", "Java archive (JAR)", "re", [f"{len(names)} files"], ["Decompile it with CFR or jadx. The manifest names the main class."])
    if "[content_types].xml" in lowered:
        macros = any(name.endswith("vbaproject.bin") for name in lowered)
        return _view("zip", "Office document", "forensics", ["contains macros"] if macros else [],
                     (["Read the macros with olevba. Do not enable them."] if macros else []) + ["Unzip it and check comments, hidden text, media and unusual files."])
    if not names:
        return _view("zip", "ZIP archive without a readable file list", None, [], ["Its directory may be damaged: try zip -FF on a copy."])
    facts = [f"{len(names)} files: " + ", ".join(names[:6]) + (" ..." if len(names) > 6 else "")]
    if locked:
        facts.append(f"{locked} need a password")
    comments = [item for item in names if ".git/" in item]
    steps = ["Look for the password in the task text, file names and other files."] if locked else ["Unpack it and run flagsift on the folder for a full brief."]
    if comments:
        facts.append("contains a Git repository")
        steps.append("Check the Git history, branches and stash: secrets are often removed in a later commit.")
    return _view("zip", "ZIP archive", None, facts, steps)


def _language(name: str, text: str) -> str | None:
    lowered = name.lower()
    for suffix, language in LANGUAGES:
        if lowered.endswith(suffix):
            return language
    first = text.lstrip()[:300]
    if first.startswith("<?php"):
        return "PHP"
    if re.match(r"#!.*python", first) or len(re.findall(r"(?m)^(?:import \w+|from [\w.]+ import |def \w+\(.*\):)", text)) >= 2:
        return "Python"
    if re.match(r"#!.*sh\b", first):
        return "shell"
    if "#include" in first and "main" in text:
        return "C"
    if re.search(r"pragma solidity", first):
        return "Solidity"
    if re.match(r"(?i)<!doctype html|<html", first):
        return "HTML"
    return None


def source(name: str, text: str, language: str) -> dict:
    votes: Counter = Counter()
    facts, steps = [], []
    for languages, pattern, category, fact, step in SOURCE_RULES:
        if language in languages:
            match = re.search(pattern, text[:400_000])
            if match:
                votes[category] += 1
                facts.append(f"line {text.count(chr(10), 0, match.start()) + 1}: {fact}")
                steps.append(step)
    category = votes.most_common(1)[0][0] if votes else {"C": "pwn", "HTML": "web", "PHP": "web", "Solidity": "blockchain", "assembly": "re", "Sage": "crypto"}.get(language, "misc")
    if not steps:
        steps = ["Read it top to bottom. Mark where input enters and where the flag is used."]
    if re.search(r"(?i)open\(['\"][^'\"]*flag|getenv\(['\"]FLAG|environ[^\n]{0,20}FLAG|\bimport FLAG|import flag", text):
        facts.append("the real flag is loaded from outside this file")
    view = _view("source", f"{language} source code", category, facts[:8], steps[:5])
    view["votes"] = dict(votes)
    return view


def prose(text: str) -> dict:
    stripped = text.strip()
    compact = re.sub(r"\s", "", stripped)
    if "PRIVATE KEY-----" in stripped:
        return _view("text", "private key", "crypto", [], ["Find what it opens: SSH, TLS traffic or an encrypted file in the same challenge.", "If the key text is cut or edited, the remaining parts may still be enough."])
    if "PUBLIC KEY-----" in stripped or "BEGIN CERTIFICATE-----" in stripped:
        return _view("text", "public key or certificate", "crypto", [], ["Read its size and numbers with openssl pkey -pubin -text, then check for a weak modulus."])
    if re.fullmatch(r"[\w-]{8,}\.[\w-]{4,}\.[\w-]*", stripped) and stripped.startswith("eyJ"):
        return _view("text", "JSON Web Token (JWT)", "web", [], ["Decode the first two parts. Check the algorithm and which claims grant access."])
    if len(re.findall(r"(?im)^\s*(?:n|e|c|p|q|ct|modulus|ciphertext)\s*[:=]\s*(?:0x)?[0-9a-f]+\s*$", stripped)) >= 2:
        return _view("text", "RSA values", "crypto", [], ["Compare e with the size of n, and look for a script that shows how the numbers were made."])
    if re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) in (32, 40, 56, 64, 96, 128) and len(stripped.split()) == 1:
        name = {32: "MD5 or NTLM", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}[len(compact)]
        return _view("text", f"{len(compact)} hex digits, the length of {name}", "crypto", [], ["It may be a hash, or a key or ciphertext. Look for what it should match."])
    lines = stripped[:40000].splitlines()
    if re.search(r"(?m)^(?:CLIENT_RANDOM|CLIENT_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_0) [0-9a-fA-F]{64} ", stripped):
        return _view("text", "TLS key log", "forensics", [], ["It decrypts the HTTPS traffic in a capture: set it as the key log file under Wireshark's TLS protocol preferences."])
    if re.match(r"ssh-(?:rsa|ed25519|dss) AAAA|ecdsa-sha2-\S+ AAAA", stripped):
        return _view("text", "SSH public key", "crypto", [], ["Read its size and numbers with ssh-keygen and openssl, then check for a weak modulus."])
    headers = {name.lower() for name in re.findall(r"(?m)^([A-Z][A-Za-z-]+): ", stripped[:4000])}
    if re.match(r"[A-Z][A-Za-z-]+: ", stripped) and headers & {"subject", "received"} and len(headers & {"from", "to", "subject", "date", "received", "return-path", "message-id", "mime-version", "delivered-to"}) >= 3:
        return _view("text", "email message", "forensics", [], ["Compare From with Return-Path, and read the Received lines from the bottom up.", "Decode its attachments and check its links without opening them."])
    if re.match(r"(?:GET|POST|PUT|DELETE) \S+ HTTP/\d|HTTP/\d(?:\.\d)? \d{3}", stripped):
        return _view("text", "saved HTTP message", "web", [], ["Check its path, cookies, parameters and body for encoded values."])
    if lines and all(re.fullmatch(r":[0-9A-Fa-f]{10,}\s*", line) for line in lines[:50]):
        return _view("text", "Intel HEX firmware", "re", [], ["Convert it to binary with objcopy, find the processor type, then open it in Ghidra."])
    if len(re.findall(r"(?m)^\s*(?:\d+\s+)?(?:>>\s+)?\d*\s*(?:LOAD|STORE|BINARY|CALL|COMPARE|RETURN|POP|BUILD|IMPORT|MAKE)_[A-Z_]+", stripped)) >= 5:
        return _view("text", "Python bytecode listing", "re", [], ["Translate it back to Python line by line: the first column is the source line number."])
    if lines and len(re.findall(r"(?mi)^[^\n]{0,60}?\b(?:mov[a-z]*|lea|push|pop|call|jmp|jn?[ez]|cmp|xor|ret|leave|ldr|str|bl)\b", stripped[:40000])) >= max(6, 0.5 * len(lines)):
        return _view("text", "assembly listing", "re", [], ["Mark the inputs, comparisons and loops first, then rewrite it as short pseudocode."])
    stamped = sum(bool(re.match(r"\S*\s?(?:[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d|\[?\d{4}-\d\d-\d\d[T ]\d\d:\d\d)", line)) for line in lines[:200])
    if stamped >= 3 and stamped >= 0.6 * len(lines[:200]):
        return _view("text", "log file", "forensics", [f"{len(stripped.splitlines())} lines"], ["Sort by time and count repeated messages: look for logins, new processes and the one line that differs."])
    if re.match(r"Volatility \d|Volatility 3 Framework", stripped) or re.search(r"(?m)^(?:Offset\(\w\)\s+(?:Name|Proto)|PID\s+PPID\s+ImageFileName)", stripped[:4000]):
        return _view("text", "Volatility output", "forensics", [], ["Look for processes with odd names, parents or arguments, then follow their network connections and files."])
    if re.search(r"(?m)^(?:Key: )?\[?HK(?:LM|CU|EY_\w+)\\", stripped):
        return _view("text", "Windows registry export", "forensics", [], ["Check values that start programs, and decode long or random-looking data."])
    if len(re.findall(r"(?:\d{4}-\d\d-\d\d[T ]\d\d:\d\d)", stripped[:40000])) >= 4:
        return _view("text", "records with times", "forensics", [f"{len(stripped.splitlines())} lines"], ["Put the events in order of time and compare them with the other files.", "Look for the one source, name or place that does not fit."])
    if re.search(r"(?m)^\S+ \S+ \S+ \[\d{2}/\w{3}/\d{4}", stripped):
        return _view("text", "web server log", "forensics", [f"{len(stripped.splitlines())} lines"], ["Group requests by address and status. Look for one address doing something different."])
    if re.fullmatch(r"[0-9a-fA-F\s]+", stripped) and len(compact) >= 16:
        return _view("text", "hex text", "crypto", [f"{len(compact) // 2} bytes"], ["Convert it to bytes and run flagsift on the result. If it stays unreadable, it is likely encrypted."])
    if re.fullmatch(r"[A-Za-z0-9+/_=\s-]+", stripped) and len(compact) >= 24 and len(stripped.split()) <= max(1, len(compact) // 40):
        return _view("text", "encoded text", "crypto", [], ["It looks like base64 or a similar encoding. Decode it, then check what the bytes are."])
    values = letters(stripped[:20000])
    if len(values) >= 60:
        if score(values) >= 42:
            return _view("text", "readable text", "misc", [], ["Read it for hints. Check first letters, odd capitals, spacing and links."])
        if coincidence(values) > 0.058:
            return _view("text", "text that looks like a simple substitution cipher", "crypto", ["letter counts are as uneven as in English"], ["Each letter probably stands for one other letter. Try a substitution solver and guess short words."])
        return _view("text", "text that looks like a keyed cipher", "crypto", ["letter counts are flatter than in English"], ["It may be Vigenere. Look for a key word in the task and pass it with --key."])
    return _view("text", "short text", "misc", [], ["Look for a pattern, encoding or key in the task text. Try --key if you find one."])


EXTENSIONS = {"png": (".png",), "jpeg": (".jpg", ".jpeg", ".jfif"), "gif": (".gif",), "pdf": (".pdf",), "wav": (".wav",), "mp3": (".mp3",), "zip": (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".odt", ".xpi", ".crx")}


def look(name: str, data: bytes, text: str | None, *, partial: bool = False) -> dict:
    """Describe one input, and say so when its name promises another type."""
    view = _look(name, data, text, partial=partial)
    promised = next((kind for kind, endings in EXTENSIONS.items() if name.lower().endswith(endings)), None)
    if promised and view["type"] not in (promised, "empty", "locked") and not (promised == "zip" and view["type"] in ("elf",)):
        view["facts"].insert(0, f"the name says {promised.upper()}, the content does not")
    return view


def _look(name: str, data: bytes, text: str | None, *, partial: bool = False) -> dict:
    """Describe one input. The name is used only for its extension; partial means data is only the start."""
    if text is None and b"\0" not in data[:400_000]:
        try:
            text = data[:400_000].decode("utf-8", "strict" if len(data) <= 400_000 else "ignore")
        except UnicodeDecodeError:
            pass
        if text and any(not (char.isprintable() or char.isspace()) for char in text[:5000]):
            text = None
    if not data:
        return _view("empty", "empty file", None)
    found = detect(data)
    if found is None and text is not None:
        base = re.split(r"[\\/]", name)[-1].lower()
        if base in ("dockerfile", "compose.yml", "compose.yaml") or base.startswith("docker-compose"):
            ports = re.findall(r"(?im)^\s*EXPOSE\s+(\d+)", text)
            return {**_view("config", "container setup", None, [f"exposes port {', '.join(ports)}"] if ports else [],
                            ["Read how the service starts and where the flag is stored."]), "role": "container"}
        if base in PROJECT_FILES:
            return _view("config", "project or package list", None, [], ["Check the pinned versions for known problems."])
        if base in ("makefile", "cmakelists.txt"):
            return _view("config", "build file", None, [], ["Read the compiler flags: they show which protections were turned off."])
        if base.endswith(".min.js") or re.match(r"(?:jquery|bootstrap|react|vue|d3|three|lodash|axios)[\w.-]*\.js$", base):
            return _view("config", "common JavaScript library", None, [], ["Usually unrelated to the challenge. Compare it with the official version if nothing else stands out."])
        if text.lstrip()[:1] in ("{", "["):
            try:
                value = json.loads(text)
            except (ValueError, RecursionError):
                value = None
            if isinstance(value, (dict, list)):
                keys = list(value)[:8] if isinstance(value, dict) else []
                web = base == "package.json"
                return _view("json", "JSON data", "web" if web else "misc", ["keys: " + ", ".join(str(key)[:40] for key in keys)] if keys else [],
                             ["Check for encoded values and tokens in three parts separated by dots."])
        records = [line for line in text.splitlines()[:50] if line.strip()]
        if len(records) >= 3 and all(line.lstrip().startswith("{") for line in records):
            windows = '"EventID"' in records[0]
            return _view("text", "Windows event log, one JSON record per line" if windows else "log with one JSON record per line", "forensics", [f"{text.count(chr(10))} lines"],
                         ["Group the records by event, user and address, and look at the rare ones.", *(["Start with new accounts (4720), scheduled tasks (4698), services (7045) and logons (4624)."] if windows else [])])
        language = _language(name, text)
        return source(name, text, language) if language else prose(text)
    if found is None:
        for suffixes, kind, what, category in NAMED:
            if name.lower().endswith(suffixes):
                return _view(kind, f"probably a {what}" if kind != "encrypted" else f"probably {what}", category, ["judged by its file name only"], DIRECTIONS[kind])
        if data[6:10] in (b"JFIF", b"Exif") and data[4:5] == b"\0":
            return _view("jpeg", "probably a JPEG image with a changed signature", "stego", ["a JPEG header follows, but the first bytes are wrong"],
                         ["Put FF D8 FF E0 at the start of a copy and open it.", "Then check what follows the end of the picture."])
        return _view("unknown", "unrecognised binary data", "misc", ["first bytes: " + data[:8].hex(" ")], DIRECTIONS["unknown"])
    kind, what, category = found
    if partial and kind in ("elf", "pe", "pcap", "pcapng", "zip"):
        general = {"elf": ["Open it in Ghidra and start from main."], "pe": ["Open it in Ghidra, or ILSpy if it is .NET."],
                   "zip": ["Unpack it and run flagsift on the folder."]}
        return _view(kind, what, category, [], general.get(kind, ["In Wireshark, start with Statistics > Protocol Hierarchy and Conversations."]))
    if kind == "elf":
        return program(data)
    if kind == "pe":
        return windows_program(data)
    if kind in ("pcap", "pcapng"):
        return capture(data, kind)
    if kind == "zip":
        return archive(data)
    facts, steps = [], list(DIRECTIONS.get(kind, DIRECTIONS["unknown"]))
    if kind == "png" and len(data) >= 26:
        width, height, depth, colour = struct.unpack_from(">IIBB", data, 16)
        facts.append(f"{width}x{height}, {depth}-bit" + (", palette" if colour == 3 else ", with transparency" if colour in (4, 6) else ""))
    elif kind == "wav" and len(data) >= 36:
        channels, rate = struct.unpack_from("<HI", data, 22)
        per_second = struct.unpack_from("<I", data, 28)[0]
        facts.append(f"{channels} channel, {rate} Hz" + (f", about {len(data) / per_second:.0f} seconds" if per_second else ""))
    elif kind == "pdf":
        marks = [label for mark, label in ((b"/JavaScript", "contains JavaScript"), (b"/EmbeddedFile", "contains attached files"), (b"/Encrypt", "is encrypted")) if mark in data]
        facts += marks + [f"{data.count(b'/Type /Page') + data.count(b'/Type/Page') - data.count(b'/Type /Pages') - data.count(b'/Type/Pages')} pages seen"]
    elif kind == "pyc":
        steps = ["Decompile it with pycdc or decompyle3, or read the bytecode with Python's dis module."]
    return _view(kind, what, category, facts, steps)


def overview(rows: list[tuple[str, dict]]) -> dict:
    """Combine single-file views into one idea of the challenge."""
    names = [re.split(r"[\\/]", name)[-1].lower() for name, _ in rows]
    site = any(name.endswith((".html", ".php", ".css", ".js")) for name in names)
    votes: Counter = Counter()
    for _, view in rows:
        kind, category = view["type"], view["category"]
        if category is None:
            continue
        if kind == "source" and view.get("votes"):
            weight = 1 + 2 * max(view["votes"].values())
        elif category == "misc":
            weight = 0.4  # prose, JSON and unknown data say little about the category
        elif view.get("role") == "library" or kind in ("text", "source"):
            weight = 1
        elif category == "stego" and site:
            weight = 0  # pictures that belong to a web site
        else:
            weight = {"elf": 5, "pe": 5, "pcap": 5, "pcapng": 5, "disk": 6, "ewf": 6, "vmdisk": 6, "memory": 6, "raw": 4, "kernel": 6}.get(kind, 2)
        votes[category] += weight

    facts, extra = [], []
    libc = next((view for _, view in rows if view["what"].startswith("C library")), None)
    if libc or any(re.match(r"libc[.-]|ld[.-]", name) for name in names):
        votes["pwn"] += 6
        facts.append("a libc is supplied: " + libc["facts"][0] if libc and libc["facts"] else "a libc or loader is supplied")
        extra.append("The supplied libc means exact addresses matter. Run the program with that version.")
    if any(view["type"] == "kernel" for _, view in rows):
        extra += DIRECTIONS["kernel"][:1]
    if any(re.search(r"(?:^|[\\/])\.git[\\/]", name) for name, _ in rows):
        facts.append("a Git repository with its history")
        extra.append("Check the Git history, branches and stash: secrets are often removed in a later commit.")
    container = any(view.get("role") == "container" for _, view in rows)
    if container:
        facts.append("container files: you can run your own copy")
        extra.append("Build the container and work against your own copy first.")
    if any(name in ("package.json", "requirements.txt", "composer.json", "pom.xml", "gemfile", "go.mod") for name in names):
        votes["web"] += 1
        extra.append("Check the pinned package versions for known problems.")
    script = max((row for row in rows if row[1]["type"] == "source" and row[1]["category"] == "crypto"),
                 key=lambda row: sum(row[1].get("votes", {}).values()), default=None)
    output = script and any(name.startswith(("out", "ciphertext", "enc", "flag.enc")) and not name.endswith((".py", ".sage")) for name in names)
    if output:
        votes["crypto"] += 4
        facts.append("a script with its saved output")
    if not sum(votes.values()):
        return {"category": None, "facts": facts, "directions": extra[:6], "container": container}

    ranked = votes.most_common(2)
    main = ranked[0][0]
    programs = ("elf", "pe", "wasm", "dex", "class", "pyc", "macho")
    targets = (*programs, "source", "pcap", "pcapng", "disk", "ewf", "vmdisk", "memory", "raw")
    name, view = max(rows, key=lambda row: (row[1].get("role") is None, row[1]["category"] == main, main == "re" and row[1]["type"] in programs,
                                            row[1].get("votes", {}).get(main, 0), row[1]["type"] in targets))
    if output and main == "crypto":
        name, view = script
    short = re.split(r"[\\/]", name)[-1]
    facts += [f"{short} {fact}" if fact.startswith("line ") else f"{short}: {fact}" for fact in view["facts"][:5]]
    steps = [f"Start with {name}: the output is what it printed, and your job is to reverse that." if output and main == "crypto" else f"Start with {name}."]
    supplied = next((row[0] for row in rows if row[1]["what"].startswith(("C source", "Rust source", "Go source", "assembly"))), None)
    if main in ("pwn", "re") and view["type"] in ("elf", "pe") and supplied:
        steps = [f"Start with {supplied}: the source is supplied. Then confirm it in {short}."]
    steps += (PWN_START if main == "pwn" and view["category"] != "pwn" else view["directions"])[:3]
    also = ranked[1][0] if len(ranked) > 1 and ranked[1][1] * 2 >= ranked[0][1] else view.get("maybe_also")
    return {"category": main, "maybe_also": also if also not in (main, "misc") else None, "facts": facts,
            "directions": list(dict.fromkeys(steps + extra))[:6], "container": container}

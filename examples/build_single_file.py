#!/usr/bin/env python3
"""Build flagsift.pyz: the whole tool in one file that runs with python3 flagsift.pyz.

  python examples/build_single_file.py flagsift.pyz

The same source always gives the same bytes, so anyone can check a release file.
"""

import io
import os
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
START = "import sys\n\nif sys.version_info < (3, 11):\n    sys.exit('flagsift needs Python 3.11 or newer')\nfrom flagsift.cli import main\n\nsys.exit(main())\n"


def build() -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, text in [("__main__.py", START.encode()), *((f"flagsift/{path.name}", path.read_bytes()) for path in sorted((ROOT / "src/flagsift").glob("*.py"))), ("LICENSE", (ROOT / "LICENSE").read_bytes())]:
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.create_system, info.external_attr, info.compress_type = 3, 0o644 << 16, zipfile.ZIP_DEFLATED
            archive.writestr(info, text)
    return b"#!/usr/bin/env python3\n" + stream.getvalue()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    output = Path(sys.argv[1])
    with open(output, "xb") as file:
        file.write(build())
    os.chmod(output, 0o755)

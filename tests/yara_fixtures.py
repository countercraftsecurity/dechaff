"""Write synthetic files for the CI YARA check (python -m tests.yara_fixtures DIR).
relabelled.elf: an ELF with a BLA-style multi-runtime plant and no BLA label at all; the structural rule must match.
one_toolchain.elf: an ELF with many Rust paths from one compiler plus Go build info, like a normal program; it must not."""
import os
import random
import sys

from tests import _build

FUSE = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"


def rust_paths(n, distinct, rnd):
    one = "".join(rnd.choice("0123456789abcdef") for _ in range(40))
    out = b""
    for i in range(n):
        h = "".join(rnd.choice("0123456789abcdef") for _ in range(40)) if distinct else one
        out += b"/rustc/" + h.encode() + b"/library/core/src/xq_guard.rs\0"
    return out


def main(d):
    rnd = random.Random(1)
    os.makedirs(d, exist_ok=True)
    plant = rust_paths(40, True, rnd) + (FUSE + b"\x01\x08" + b"0101" * 4) * 6 + b"\xff Go buildinf:\x08\x02" + bytes(16)
    with open(os.path.join(d, "relabelled.elf"), "wb") as f:
        f.write(_build.elf() + plant)
    with open(os.path.join(d, "one_toolchain.elf"), "wb") as f:
        f.write(_build.elf() + rust_paths(200, False, rnd) + b"\xff Go buildinf:\x08\x02" + bytes(16))


if __name__ == "__main__":
    main(sys.argv[1])

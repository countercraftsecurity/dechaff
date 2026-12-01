"""Malformed, truncated and random input never crashes the tool."""
import os
import random
import unittest

from dechaff import analyse

from . import _build as B


class Robust(unittest.TestCase):
    def test_truncations(self):
        for _, bad in (B.pe_with_enclave_section(), B.elf_with_trailer(), B.dex_with_trailer(), B.jvm_with_attribute(),
                       B.pyc_with_records(), B.apk_with_bla_shield()):
            for n in sorted({0, 1, 2, 4, 16, 63, 64, 100, 200, 0x3f, 0x1ff, 0x201, len(bad) // 2, len(bad) - 1}):
                analyse(bad[:n])

    def test_bit_flips(self):
        rnd = random.Random(1234)
        for _, bad in (B.pe_with_enclave_section(), B.elf_with_trailer(), B.jvm_with_attribute()):
            for _ in range(200):
                b = bytearray(bad)
                for _ in range(4):
                    b[rnd.randrange(min(len(b), 0x300))] = rnd.randrange(256)
                analyse(bytes(b))

    def test_random(self):
        for n in (0, 10, 1000, 70000):
            analyse(os.urandom(n))


if __name__ == "__main__":
    unittest.main()

"""Strip each synthetic BLA layer and check the original comes back byte for byte."""
import unittest

from dechaff import analyse

from . import _build as B


class ExactRestore(unittest.TestCase):
    def check(self, pair, layer="BLA"):
        orig, bad = pair
        rep, clean, removed = analyse(bad)
        self.assertEqual(rep["layer"], layer)
        self.assertTrue(rep["verdict"].startswith("bla_stripped"), rep["verdict"])
        self.assertEqual(clean, orig)
        self.assertTrue(removed)
        # and the original itself is left alone
        rep0, clean0, removed0 = analyse(orig)
        self.assertEqual(clean0, orig)
        self.assertFalse(removed0)
        self.assertIsNone(rep0["layer"])
        return rep

    def test_pe_trailer(self):
        self.check(B.pe_with_trailer())

    def test_pe_slack_plant(self):
        self.check(B.pe_with_slack_plant())

    def test_pe_enclave_section_and_341_trailer(self):
        rep = self.check(B.pe_with_enclave_section())
        self.assertIn("pe_enclave_section", [f["kind"] for f in rep["findings"] if f.get("certain")])

    def test_elf_341_trailer(self):
        self.check(B.elf_with_trailer())

    def test_dex_trailer(self):
        self.check(B.dex_with_trailer())

    def test_dex_trailer_310_no_marker(self):
        self.check(B.dex_with_trailer_310())

    def test_il2cpp_trailer_310_no_marker(self):
        self.check(B.il2cpp_with_trailer_310())

    def test_jvm_attribute(self):
        self.check(B.jvm_with_attribute())

    def test_jvm_trailer(self):
        self.check(B.jvm_with_trailer())

    def test_pyc_records(self):
        self.check(B.pyc_with_records())

    # BLA 3.4.3+ / 3.7.0
    def test_pe_enclave_370_all_arches(self):
        for arch in ("x64", "x86", "arm64"):
            with self.subTest(arch=arch):
                self.check(B.pe_with_enclave_370(arch))

    def test_pe_slack_370_all_arches(self):
        for arch in ("x64", "x86", "arm64"):
            with self.subTest(arch=arch):
                rep = self.check(B.pe_with_slack_370(arch))
                self.assertIn("pe_slack_plant", [f["kind"] for f in rep["findings"] if f.get("certain")])

    def test_dotnet_banner_free_trailer(self):
        self.check(B.dotnet_with_new_trailer())

    def test_pyc_unicode_records(self):
        self.check(B.pyc_with_unicode_records())

    def test_jvm_protected_twice(self):
        rep = self.check(B.jvm_protected_twice())
        self.assertIn("2 class attributes", " ".join(f.get("note", "") for f in rep["findings"]))


class Embedded(unittest.TestCase):
    def test_length_prefixed_bla_pe_inside_container(self):
        import struct
        orig, bad = B.pe_with_enclave_370("x64")
        head, tail = b"\x11" * 0x300, b"BSJB" + b"\x22" * 0x200
        outer = head + struct.pack("<I", len(bad)) + bad + tail
        rep, clean, removed = analyse(outer)
        self.assertTrue(rep["verdict"].startswith("bla_stripped"), rep["verdict"])
        f = [x for x in rep["findings"] if x["kind"] == "embedded_bla_payload"][0]
        off = len(head) + 4
        self.assertEqual(f["offset"], off)
        self.assertEqual(len(clean), len(outer))
        self.assertEqual(clean[off:off + f["clean_length"]], orig)
        self.assertFalse(clean[off + f["clean_length"]:off + len(bad)].strip(b"\0"))
        self.assertEqual(clean[:len(head) + 4] + clean[off + len(bad):], outer[:len(head) + 4] + tail)
        self.assertEqual(rep["bla_content_remaining"], [])

    def test_unprefixed_pe_not_touched(self):
        orig, bad = B.pe_with_trailer()
        outer = b"\x11" * 0x300 + b"\0\0\0\0" + bad + b"\x22" * 64
        rep, clean, removed = analyse(outer)
        self.assertFalse([x for x in rep["findings"] if x["kind"] == "embedded_bla_payload"])
        self.assertEqual(clean, outer)


class Archives(unittest.TestCase):
    def test_apk_bla_shield(self):
        orig, bad = B.apk_with_bla_shield()
        rep, clean, _ = analyse(bad)
        self.assertEqual(rep["layer"], "BLA")
        self.assertEqual(B.members(clean), orig)

    def test_apk_rebranded_fork(self):
        orig, bad = B.apk_with_rebrand()
        rep, clean, _ = analyse(bad)
        self.assertEqual(rep["layer"], "BLA")
        self.assertEqual(B.members(clean), orig)
        self.assertIn("bla_rebrand", [f["kind"] for f in rep["findings"]] if "findings" in rep else str(rep))

    def test_rebrand_lookalike_untouched(self):
        m, z = B.apk_rebrand_lookalike()
        rep, clean, removed = analyse(z)
        self.assertIsNone(rep["layer"])
        self.assertEqual(clean, z)

    def test_apk_pre_oct_2026_layout(self):
        orig, bad = B.apk_with_old_layout()
        rep, clean, _ = analyse(bad)
        self.assertEqual(B.members(clean), orig)

    def test_nested_bla_members_flagged(self):
        m, z = B.apk_nested_bla()
        rep, clean, removed = analyse(z)
        self.assertEqual(clean, z)
        self.assertTrue(rep["verdict"].startswith("bla_present_not_stripped"), rep["verdict"])
        self.assertIn("nested_bla_decoy_members", [x["kind"] for x in rep["bla_content_remaining"]])

    def test_lookalike_zip_untouched(self):
        m, z = B.zip_lookalike()
        rep, clean, removed = analyse(z)
        self.assertIsNone(rep["layer"])
        self.assertEqual(clean, z)
        self.assertFalse(removed)


if __name__ == "__main__":
    unittest.main()


class Bla37Part2(unittest.TestCase):
    def test_macho_thin_trailer_exact(self):
        orig, bad = B.macho_with_trailer()
        rep, clean, removed = analyse(bad)
        self.assertEqual(clean, orig)
        self.assertTrue(rep["verdict"].startswith("bla_stripped"), rep["verdict"])
        self.assertEqual(rep["format"], "mach-o")
        rep0, clean0, _ = analyse(orig)
        self.assertEqual(clean0, orig)
        self.assertEqual(rep0["verdict"], "clean")

    def test_macho_fat_trailer_after_last_slice(self):
        orig, bad = B.macho_fat_with_trailer()
        rep, clean, removed = analyse(bad)
        self.assertEqual(clean, orig)
        self.assertTrue(rep["verdict"].startswith("bla_stripped"), rep["verdict"])

    def test_signed_macho_note(self):
        rep, clean, removed = analyse(B.macho_thin(signed=True))
        self.assertEqual(rep["verdict"], "clean")
        self.assertIn("bunfs-snapshot", rep.get("note", ""))

    def test_bunfs_snapshot_is_decoy_file(self):
        rep, clean, removed = analyse(B.bunfs_snapshot())
        self.assertTrue(rep["verdict"].startswith("bla_decoy_file"), rep["verdict"])
        self.assertEqual(rep["layer"], "BLA")

    def test_sqlite_honey_schema_flagged(self):
        rep, clean, removed = analyse(B.sqlite_with_honey_schema())
        self.assertTrue(rep["verdict"].startswith("bla_present_not_stripped"), rep["verdict"])
        self.assertIn("sqlite_honey_schema", [x["kind"] for x in rep["bla_content_remaining"]])


class MachOSignedAfterBla(unittest.TestCase):
    def test_trailer_zeroed_in_place(self):
        b, t, sig = B.macho_signed_after_bla()
        rep, clean, removed = analyse(b)
        self.assertEqual(len(clean), len(b))
        self.assertFalse(clean[t:sig].strip(b"\0"))
        self.assertEqual(clean[:t], b[:t])
        self.assertEqual(clean[sig:], b[sig:])
        self.assertTrue(rep["verdict"].startswith("bla_stripped"), rep["verdict"])


class TrailerInside(unittest.TestCase):
    def test_trailer_inside_without_length_zeroed(self):
        import zlib
        orig, bad = B.pe_with_trailer()
        tr = B.T370 + zlib.compress(b'{"format":1,"packages":[{"name":"sgx-enclave-rt","version":"0.0.0"}]}' + b" " * 400)
        head, tail = b"\x11" * 0x300 + b"\0\0\0\0", b"REALDATA" * 64
        outer = head + orig + tr + tail
        rep, clean, removed = analyse(outer)
        self.assertEqual(len(clean), len(outer))
        t = len(head) + len(orig)
        self.assertFalse(clean[t:t + len(tr)].strip(b"\0"))
        self.assertEqual(clean[t + len(tr):], tail)
        self.assertEqual(clean[:t], outer[:t])
        self.assertIn("bla_trailer_zeroed", [f["kind"] for f in rep["findings"]])

    def test_trailer_without_auditable_block_kept(self):
        orig, bad = B.pe_with_trailer()
        outer = b"\x11" * 0x300 + b"\0\0\0\0" + bad + b"REALDATA" * 64
        rep, clean, removed = analyse(outer)
        self.assertEqual(clean, outer)


class CompiledInStrings(unittest.TestCase):
    def test_header_strings_blanked_with_neutralise(self):
        hdr = b"".join(b"/rustc/%08x%s/library/core/src/enclave.rs\x00" % (i, b"b1445ae861d9d28b31142a172275e36e") for i in range(8))
        b = B.pe(overlay=b"real string\x00" + hdr + b"PROTECTED_CANARY_CREDENTIAL=sk_live_x\x00another real\x00")
        rep0, clean0, _ = analyse(b)
        self.assertTrue(rep0["verdict"].startswith("bla_present_not_stripped"))
        rep, clean, removed = analyse(b, neutralise=True)
        self.assertEqual(len(clean), len(b))
        self.assertNotIn(b"/library/core/src/enclave.rs", clean)
        self.assertNotIn(b"PROTECTED_CANARY_CREDENTIAL", clean)
        self.assertIn(b"real string\x00", clean)
        self.assertIn(b"\x00another real\x00", clean)
        self.assertEqual(rep["bla_content_remaining"], [])
        self.assertTrue(rep["verdict"].startswith("bla_stripped"), rep["verdict"])


class TrailerEnd32(unittest.TestCase):
    def test_32_banner_trailer_never_bounded(self):
        import zlib
        from dechaff.bla import TRAILER, trailer_end
        b = b"x" * 64 + TRAILER + zlib.compress(b'{"format":1,"packages":[]}' + b" " * 200) + b"more trailer bytes"
        self.assertIsNone(trailer_end(b, 64))

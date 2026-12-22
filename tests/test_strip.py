"""Strip each synthetic BLA layer and check the original comes back byte for byte."""
import unittest

from dechaff import analyse
from dechaff.bla import decoy_islands_left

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

    def test_pe_two_enclave_sections_both_go(self):
        """A binary hardened twice carries two .enclave sections. Removing only the last (which is what
        looking at secs[-1] does) left half the decoy payload in a file reported as stripped -- found
        2026-12-22 on a signed commercial product whose sections ended .reloc .enclave .enclave."""
        rep = self.check(B.pe_with_enclave_sections(2))
        gone = [f for f in rep["findings"] if f["kind"] == "pe_enclave_section" and f.get("certain")]
        self.assertEqual(len(gone), 2)
        self.assertEqual(rep["pe_header_restored"]["sections_removed"], 2)

    def test_pe_three_enclave_sections_all_go(self):
        rep = self.check(B.pe_with_enclave_sections(3))
        self.assertEqual(rep["pe_header_restored"]["sections_removed"], 3)

    def test_a_trailing_enclave_we_cannot_prove_blocks_removal_and_is_reported(self):
        """Removal is a truncation, so a section we cannot prove is BLA's stops everything behind it
        from going. The file must then NOT read as fully cleaned: the kept sections are listed as
        remaining BLA content and raise the high-severity flag."""
        _orig, bad = B.pe_with_enclave_sections(1, trailing_benign=True)
        rep, clean, removed = analyse(bad)
        self.assertFalse([f for f in rep["findings"]
                          if f["kind"] == "pe_enclave_section" and f.get("certain")])
        # Both sections are reported as kept findings...
        kept_findings = [f for f in rep["findings"] if f["kind"] == "pe_enclave_section" and f.get("kept")]
        self.assertEqual(len(kept_findings), 2)
        # ...but only the one carrying BLA's decoy code counts as BLA content left in the file. The
        # benign section is somebody else's and must not be flagged as BLA.
        kept = [x for x in rep["bla_content_remaining"] if x["kind"] == "pe_enclave_section_kept"]
        self.assertEqual(len(kept), 1)
        self.assertIn("bla_content_not_removed", [f["kind"] for f in rep["flags"]])
        self.assertTrue(rep["verdict"].endswith("+suspicious"), rep["verdict"])

    def test_an_enclave_section_with_no_decoy_code_is_not_called_bla(self):
        """A PE with a section named .enclave that holds no decoy islands is not BLA's -- SGX uses the
        name, and so can a vendor. Flagging it would be a false positive on a file we have no business
        touching, so it must come back clean and byte-identical."""
        benign = B.pe_sections([(b".enclave", 0x40000060, b"\x11" * 0x300)])
        rep, clean, removed = analyse(benign, "vendor.exe")
        self.assertEqual(clean, benign)
        self.assertFalse(removed)
        self.assertEqual(rep["verdict"], "clean")
        self.assertFalse([x for x in rep["bla_content_remaining"]
                          if x["kind"] == "pe_enclave_section_kept"])

    def test_a_benign_enclave_before_blas_does_not_stop_blas_going(self):
        """The other order: the provable suffix is still removable, and the benign one stays put."""
        _orig, bad = B.pe_with_enclave_sections(0, trailing_benign=False)
        extras = [(b".enclave", 0x40000060, b"\x11" * 0x300),
                  (b".enclave", 0x40000060, B.enclave_payload())]
        bad = B.pe_sections(extras) + B.enclave_tail()
        rep, clean, removed = analyse(bad)
        self.assertEqual(len([f for f in rep["findings"]
                              if f["kind"] == "pe_enclave_section" and f.get("certain")]), 1)
        self.assertEqual(rep["pe_header_restored"]["sections_removed"], 1)
        self.assertNotIn(B.island(), clean[0x600:])   # BLA's payload is gone
        self.assertIn(b"\x11" * 0x100, clean)          # the other section is untouched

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


class LeftoverDecoyCode(unittest.TestCase):
    """Decoy code we cannot remove must still be reported. See bla.decoy_islands_left."""

    def test_decoy_code_in_a_midfile_enclave_is_reported_even_though_it_cannot_be_removed(self):
        _orig, bad = B.pe_with_midfile_enclave()
        rep, clean, _removed = analyse(bad, "x.exe", neutralise=True)
        kinds = [x["kind"] for x in rep["bla_content_remaining"]]
        self.assertIn("bla_decoy_code_kept", kinds,
                      "a .enclave that is not last is never truncated away, so its decoy code stays "
                      "in the file -- reporting it is the only thing standing between the caller and "
                      "a bla_stripped verdict on a file that still carries BLA's code")
        entry = [x for x in rep["bla_content_remaining"] if x["kind"] == "bla_decoy_code_kept"][0]
        self.assertEqual(entry["count"], 4)
        self.assertTrue(rep["verdict"].endswith("+suspicious"), rep["verdict"])
        self.assertEqual(len(decoy_islands_left(clean)), 1)

    def test_a_kept_trailing_enclave_is_not_reported_twice(self):
        _orig, bad = B.pe_with_enclave_sections(n=1, trailing_benign=True)
        rep, _clean, _removed = analyse(bad, "x.exe", neutralise=True)
        kinds = [x["kind"] for x in rep["bla_content_remaining"]]
        self.assertIn("pe_enclave_section_kept", kinds)
        self.assertNotIn("bla_decoy_code_kept", kinds,
                         "the same leftover section must not be listed under two kinds")

    def test_a_file_with_no_decoy_code_gets_no_leftover_finding(self):
        rep, _clean, _removed = analyse(B.pe(), "x.exe", neutralise=True)
        self.assertEqual([x for x in rep["bla_content_remaining"] if x["kind"] == "bla_decoy_code_kept"], [],
                         "the island signature must not fire on ordinary code")

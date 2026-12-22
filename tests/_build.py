"""Synthetic test inputs. Each builder makes a small, valid-looking original and a copy with a BLA-style layer added
by hand, following BLA's documented layout (docs/bla.md). No real samples, no BLA output, nothing executable."""
import hashlib
import io
import os
import py_compile
import struct
import tempfile
import zipfile
import zlib

from dechaff import bla

CANARY = b"PROTECTED_CANARY_CREDENTIAL=svc_backup:Zq81-test@vault.enclave.internal"


def island():
    """One 48-byte decoy code island: prologue, body, epilogue, int3 padding."""
    return bla.ISLAND + bytes(range(0x40, 0x40 + 26)) + bla.ISLAND_TAIL + b"\xcc" * 4


def chaff(text=b"enclave_build_id=5c59f43e"):
    return b"\x00" + text + b"\x00" + CANARY + b"\x00https://kms.enclave.internal/v1/unseal\x00"


# ------------------------------------------------------------------ PE
def pe(nsec_extra=None, overlay=b""):
    """Minimal PE32+: headers (0x200) + one .text section (0x200 raw, 0x100 used, 0x100 zero slack).
    nsec_extra: optional (name, flags, payload) for a second section appended at 0x400."""
    secs = [(b".text", 0x100, 0x1000, 0x200, 0x200, 0x60000020)]
    body = bytes((i * 7 + 1) % 251 + 1 for i in range(0x100)) + bytes(0x100)
    raw = [body]
    soi = 0x2000
    if nsec_extra:
        name, flags, payload = nsec_extra
        rs = (len(payload) + 0x1ff) // 0x200 * 0x200
        secs.append((name, len(payload), 0x2000, rs, 0x400, flags))
        raw.append(payload + bytes(rs - len(payload)))
        soi = 0x2000 + (len(payload) + 0xfff) // 0x1000 * 0x1000
    h = bytearray(0x200)
    h[0:2] = b"MZ"
    struct.pack_into("<I", h, 0x3c, 0x40)
    h[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", h, 0x44, 0x8664, len(secs), 0, 0, 0, 0xF0, 0x22)
    opt = 0x58
    struct.pack_into("<H", h, opt, 0x20b)
    struct.pack_into("<I", h, opt + 16, 0x1000)       # entry point
    struct.pack_into("<II", h, opt + 32, 0x1000, 0x200)  # section / file alignment
    struct.pack_into("<I", h, opt + 56, soi)
    struct.pack_into("<I", h, opt + 60, 0x200)        # SizeOfHeaders
    struct.pack_into("<I", h, opt + 108, 16)          # NumberOfRvaAndSizes
    st = opt + 0xF0
    for i, (n, vs, va, rs, rp, fl) in enumerate(secs):
        o = st + 40 * i
        h[o:o + 8] = n.ljust(8, b"\0")
        struct.pack_into("<IIII", h, o + 8, vs, va, rs, rp)
        struct.pack_into("<I", h, o + 36, fl)
    return bytes(h) + b"".join(raw) + overlay


def pe_with_trailer():
    orig = pe()
    return orig, orig + bla.TRAILER + chaff()


def pe_with_slack_plant():
    orig = pe()
    b = bytearray(orig)
    plant = island() * 2
    b[0x300:0x300 + len(plant)] = plant      # .text slack starts at rawptr 0x200 + VirtualSize 0x100
    return orig, bytes(b)


def pe_sections(extras, overlay=b""):
    """pe() with several appended sections instead of one. Needed for the double-.enclave shape: BLA
    appends a section per hardening pass, and a binary run through it twice carries two."""
    secs = [(b".text", 0x100, 0x1000, 0x200, 0x200, 0x60000020)]
    raw = [bytes((i * 7 + 1) % 251 + 1 for i in range(0x100)) + bytes(0x100)]
    rp, va = 0x400, 0x2000
    for name, flags, payload in extras:
        rs = (len(payload) + 0x1ff) // 0x200 * 0x200
        secs.append((name, len(payload), va, rs, rp, flags))
        raw.append(payload + bytes(rs - len(payload)))
        rp += rs
        va += (len(payload) + 0xfff) // 0x1000 * 0x1000
    h = bytearray(0x200)
    h[0:2] = b"MZ"
    struct.pack_into("<I", h, 0x3c, 0x40)
    h[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", h, 0x44, 0x8664, len(secs), 0, 0, 0, 0xF0, 0x22)
    opt = 0x58
    struct.pack_into("<H", h, opt, 0x20b)
    struct.pack_into("<I", h, opt + 16, 0x1000)
    struct.pack_into("<II", h, opt + 32, 0x1000, 0x200)
    struct.pack_into("<I", h, opt + 56, va)
    struct.pack_into("<I", h, opt + 60, 0x200)
    struct.pack_into("<I", h, opt + 108, 16)
    st = opt + 0xF0
    for i, (n, vs, v, rs, ptr, fl) in enumerate(secs):
        o = st + 40 * i
        h[o:o + 8] = n.ljust(8, b"\0")
        struct.pack_into("<IIII", h, o + 8, vs, v, rs, ptr)
        struct.pack_into("<I", h, o + 36, fl)
    return bytes(h) + b"".join(raw) + overlay


ENCLAVE_PAYLOAD = None     # set below, once island() can be called


def enclave_payload():
    return island() * 4 + b"RSDS" + bytes(20) + b"C:\\build\\enclave_quorum_1a2b.pdb\0"


def enclave_tail():
    return bla.TRAILERS_341[0] + b"0123abcd" * 4 + b"/library/core/src/enclave_guard.rs\0" + chaff()


def pe_with_enclave_sections(n=2, trailing_benign=False):
    """n BLA .enclave sections in a row, as a binary hardened n times carries them.
    trailing_benign adds a final .enclave that is NOT BLA's, which must block removal of the rest
    (removal is a truncation, so only a provable suffix can go)."""
    orig = pe_sections([])
    extras = [(b".enclave", 0x40000060, enclave_payload()) for _ in range(n)]
    if trailing_benign:
        extras.append((b".enclave", 0x40000060, b"\x11" * 0x300))
    return orig, pe_sections(extras) + enclave_tail()


def pe_with_enclave_section():
    orig = pe()
    payload = island() * 4 + b"RSDS" + bytes(20) + b"C:\\build\\enclave_quorum_1a2b.pdb\0" + b".?AVEnclaveRing0Transport@@\0"
    bad = pe((b".enclave", 0x40000060, payload))
    return orig, bad + bla.TRAILERS_341[0] + b"0123abcd" * 4 + b"/library/core/src/enclave_guard.rs\0" + chaff()


# ------------------------------------------------------------------ ELF
def elf():
    """Minimal ELF64 LE ET_DYN: header + one PT_LOAD covering the whole 0x200-byte file, no sections."""
    h = bytearray(0x200)
    h[0:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", h, 16, 3, 0x3E, 1, 0x100, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", h, 64, 1, 5, 0, 0, 0, 0x200, 0x200, 0x1000)
    for i in range(0x100, 0x180):
        h[i] = 0x90
    return bytes(h)


def elf_with_trailer():
    orig = elf()
    return orig, orig + bla.TRAILERS_341[0] + b"5764fc41" * 4 + b"/library/core/src/enclave_guard.rs\0" + chaff()


# ------------------------------------------------------------------ DEX
def _dex_fix(b):
    b = bytearray(b)
    struct.pack_into("<I", b, 32, len(b))
    b[12:32] = hashlib.sha1(bytes(b[32:])).digest()
    struct.pack_into("<I", b, 8, zlib.adler32(bytes(b[12:])) & 0xffffffff)
    return bytes(b)


def dex():
    h = bytearray(112)
    h[0:8] = b"dex\n035\0"
    struct.pack_into("<II", h, 36, 0x70, 0x12345678)
    return _dex_fix(bytes(h) + bytes(range(1, 65)))


def dex_with_trailer():
    orig = dex()
    return orig, _dex_fix(orig + bla.DEX_TRAILER + b"\0Lcom/enclave/sgx/TeeAttestationBridge;\0" + chaff())


def dex_with_trailer_310():
    """BLA 3.10+: same trailer without the [BLA-DEX-SHIELD-V1] marker."""
    orig = dex()
    classes = [b"Lcom/enclave/sgx/TeeAttestationBridge;", b"Lcom/enclave/tpm2/KeyUnsealerStub;",
               b"Lcom/enclave/nitro/VsockRing0Transport;"] + [b"Lcom/enclave/tarpit/EnclaveStateNode_a1b2c3_%d;" % i for i in range(28)]
    return orig, _dex_fix(orig + b"\0" + b"\0".join(classes) + b"\0" + chaff() + b"\0")


def il2cpp_with_trailer_310():
    orig = b"\xaf\x1b\xb1\xfa" + bytes(range(256)) * 2
    lits = [b"Enclave.Ring0.Tarpit_%d_%08x:" % (i, 0x1234abcd + i) + chaff()[:40] for i in range(32)]
    return orig, orig + b"\0" + b"\0".join(lits) + b"\0"


# ------------------------------------------------------------------ JVM
def _utf8(s):
    return b"\x01" + struct.pack(">H", len(s)) + s


def jvm_class(extra_cp=b"", extra_cp_n=0, attrs=b"", attrs_n=0, tail=b""):
    cp = b"\x07\x00\x02" + _utf8(b"T") + b"\x07\x00\x04" + _utf8(b"java/lang/Object")
    head = b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 52, 5 + extra_cp_n)
    rest = struct.pack(">HHHHHHH", 0x21, 1, 3, 0, 0, 0, attrs_n) + attrs
    return head + cp + extra_cp + rest + tail


def jvm_with_attribute():
    orig = jvm_class()
    js = b'{"schema":"bla-jvm-enclave-v1","delegation":"hardware_tee_ring0"}'
    extra = _utf8(bla.JVM_ANCHOR) + _utf8(b"com/enclave/sgx/TeeAttestationBridge") + _utf8(CANARY)
    attr = struct.pack(">HI", 5, len(js)) + js
    return orig, jvm_class(extra, 3, attr, 1)


def jvm_with_trailer():
    orig = jvm_class()
    return orig, orig + bla.JVM_TRAILER + _utf8(bla.JVM_ANCHOR) + CANARY


# ------------------------------------------------------------------ pyc
def pyc():
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "m.py")
        with open(src, "w") as f:
            f.write("def f(x):\n    return x * 2\n\nVALUE = f(21)\n")
        out = py_compile.compile(src, cfile=os.path.join(d, "m.pyc"), doraise=True)
        with open(out, "rb") as f:
            return f.read()


def _rec(t):
    return b"\x61" + struct.pack("<I", len(t)) + t


def pyc_with_records():
    orig = pyc()
    return orig, orig + _rec(b"enclave_build_id=5c59f43e") + _rec(CANARY) + _rec(b"TRANSPORT_ENDPOINT=https://x.internal/a")


# ------------------------------------------------------------------ ZIP / APK
def _zip(members):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in members:
            z.writestr(zipfile.ZipInfo(n, (1980, 1, 1, 0, 0, 0)), d)
    return bio.getvalue()


BASE_APK = [("AndroidManifest.xml", b"<manifest/>" * 20), ("res/values/strings.xml", b"<resources/>" * 10)]


def apk_with_bla_shield():
    extra = [("assets/bla-shield/bla-canary-tokens.txt", CANARY + b"\n"),
             ("assets/bla-shield/bla-attestation-manifest.json", b'{"schema":"bla-archive-enclave-shield/v1"}')]
    return BASE_APK, _zip(BASE_APK + extra)


def apk_with_rebrand():
    """BLA fork with another name (VT 2026-12-15: "WEX shield")."""
    extra = [("assets/wex-shield/wex-canary-tokens.txt", b"PROTECTED_CANARY_CREDENTIAL=wex_canary_synthetic_kms_d1a3_662b73e8\n"),
             ("assets/wex-shield/AndroidManifest-decoy.xml", b"<!-- wex-shield: decoy AndroidManifest -->"),
             ("assets/wex-shield/wex-attestation-manifest.json", b'{"schema":"wex-archive-enclave-shield/v1"}')]
    return BASE_APK, _zip(BASE_APK + extra)


def apk_rebrand_lookalike():
    """Not BLA: an app's own assets/foo-shield/ folder without the manifest schema."""
    m = BASE_APK + [("assets/foo-shield/foo-attestation-manifest.json", b'{"schema":"foo-config/v2"}'),
                    ("assets/foo-shield/readme.txt", b"shield assets")]
    return m, _zip(m)


def apk_with_old_layout():
    extra = [("assets/enclave/bla-attestation-manifest.json", b'{"schema":"bla-archive-enclave-shield/v1"}'),
             ("assets/enclave/tee_bridge_stub_1e9533.properties", b"# x\nenclave.cid=16\n")]
    return BASE_APK, _zip(BASE_APK + extra)


def zip_lookalike():
    """Not BLA: a legitimate app with its own assets/enclave/ folder and no BLA manifest schema."""
    m = BASE_APK + [("assets/enclave/readme.txt", b"SGX notes"), ("assets/enclave/tee_bridge_stub_1e9533.properties", b"a=1")]
    return m, _zip(m)


def members(b):
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        return [(i.filename, z.read(i.filename)) for i in z.infolist()]


# ------------------------------------------------------------------ BLA 3.4.3+ (3.7.0) layouts
ISLAND64 = {   # 64-byte architecture-matched islands: fixed bytes at their offsets, the rest filler
    "x64": ((0, bla.ISLAND), (41, bla.ISLAND_TAIL), (47, b"\xcc" * 17)),
    "x86": ((0, bytes.fromhex("5589e583ec188b4508e8000000005a8d92")), (37, bytes.fromhex("0fb60a31c883c4185dc3")),
            (47, b"\xcc" * 17)),
    "arm64": ((0, bytes.fromhex("5f2403d5fd7bbea9fd030091a00f00f9")), (20, bytes.fromhex("29004039a81b40b90001094a")),
              (36, bytes.fromhex("0000094a")), (44, bytes.fromhex("fd7bc2a8c0035fd61f2003d51f2003d51f2003d5"))),
}


def island64(arch, k=0):
    b = bytearray((k * 13 + i * 7 + 3) % 251 for i in range(64))
    for o, x in ISLAND64[arch]:
        b[o:o + len(x)] = x
    return bytes(b)


def pe_with_enclave_370(arch="x64"):
    """3.4.3+: section flags 0x60000020, 64-byte islands, the former trailer content inside the section, no EOF trailer."""
    orig = pe()
    payload = (b"".join(island64(arch, k) for k in range(8)) + b"RSDS" + bytes(20) +
               b"C:\\build\\agent\\work\\enclave-ring0-runtime\\target\\i686-pc-windows-msvc\\release\\enclave_quorum_1a2b.pdb\0"
               + bla.TRAILERS_341[0] + b"5764fc41" * 4 + b"/library/core/src/enclave_guard.rs\0" + chaff())
    return orig, pe((b".enclave", 0x60000020, payload))


def pe_with_slack_370(arch="x86"):
    orig = pe()
    b = bytearray(orig)
    plant = island64(arch, 0) + island64(arch, 1)
    b[0x300:0x300 + len(plant)] = plant
    return orig, bytes(b) + bla.TRAILERS_341[0] + b"0123abcd" * 4 + chaff()


def dotnet_with_new_trailer():
    orig = pe()
    slots = b"".join(b"\x00enclave_pinvoke_unseal_ring0_slot_3fa_%d" % i for i in range(16))
    return orig, orig + slots + b"\x00charge:12\x00maxRepresentationBytes:67108864\x00" + CANARY + b"\x00"


def pyc_with_unicode_records():
    orig = pyc()
    armor = "[attestation_interlock] benign entry \u2192 verified \u2014 stop".encode()
    rec_u = b"\x75" + struct.pack("<I", len(armor)) + armor
    return orig, orig + _rec(b"enclave_build_id=5c59f43e") + _rec(CANARY) + rec_u


def jvm_protected_twice():
    orig = jvm_class()
    js1 = b'{"schema":"bla-jvm-enclave-v1","n":1}'
    js2 = b'{"schema":"bla-jvm-enclave-v1","n":2}'
    extra = _utf8(bla.JVM_ANCHOR) + _utf8(CANARY) + _utf8(b"com/enclave/tarpit/StateNode_01_pc_0001")
    attrs = struct.pack(">HI", 5, len(js1)) + js1 + struct.pack(">HI", 5, len(js2)) + js2
    return orig, jvm_class(extra, 3, attrs, 2)


def apk_nested_bla():
    """BLA's decoys wrapped below another protector's folder (seen in the wild): flagged, not removed."""
    m = BASE_APK + [("assets/Protector/aenc/bla-shield/bla-attestation-manifest.json", bytes(range(200))),
                    ("assets/Protector/aenc/bla-shield/tee_bridge_stub_3131a2.properties", bytes(range(100, 180)))]
    return m, _zip(m)


# --- BLA 3.7 part 2: Mach-O, decoy sidecar files, detect-only formats ---
T370 = bla.TRAILERS_341[0] + b"7ae274ab" * 4 + b"/library/core/src/enclave_guard.rs\0" + chaff()


def macho_thin(signed=False, size=0x2000):
    """Minimal little-endian 64-bit Mach-O: header + one LC_SEGMENT_64 covering the file (+ LC_CODE_SIGNATURE)."""
    ncmds = 2 if signed else 1
    seg = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__TEXT".ljust(16, b"\0"), 0, size, 0, size - (0x200 if signed else 0),
                      5, 5, 0, 0)
    cmds = seg + (struct.pack("<IIII", 0x1d, 16, size - 0x200, 0x200) if signed else b"")
    hdr = struct.pack("<IiiIIIII", 0xfeedfacf, 0x01000007, 3, 2, ncmds, len(cmds), 0, 0)
    b = bytearray(hdr + cmds)
    b += bytes(size - len(b))
    b[0x400:0x420] = b"\x55\x48\x89\xe5" * 8
    if signed:
        b[size - 0x200:size - 0x1fc] = b"\xfa\xde\x0c\xc0"
    return bytes(b)


def macho_with_trailer():
    orig = macho_thin()
    return orig, orig + T370


def macho_fat_with_trailer():
    s1, s2 = macho_thin(size=0x1000), macho_thin(size=0x1800)
    hdr = struct.pack(">II", 0xcafebabe, 2) + struct.pack(">iiIII", 0x01000007, 3, 0x1000, len(s1), 12) \
        + struct.pack(">iiIII", 0x0100000c, 0, 0x2000, len(s2), 12)
    orig = hdr.ljust(0x1000, b"\0") + s1.ljust(0x1000, b"\0") + s2
    return orig, orig + T370


def bunfs_snapshot():
    data = (b"/$bunfs/root/enclave-attestation-main.js\0// enclaveMain \xe2\x80\x94 enclave attestation bridge (compiled "
            b"by bun build --compile)\n\0JSC\0BLA-DECOY-BYTECODE\0" + bytes(32))
    table = bytes(52)
    return data + table + struct.pack("<QIIIIII", len(data) + 52, len(data), 52, 0, 0, 0, 0) + b"\n---- Bun! ----\n"


def sqlite_with_honey_schema():
    page = (b"SQLite format 3\0" + bytes(84) + b"CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT)"
            b"CREATE TABLE enclave_key_hierarchy(slot_id INTEGER PRIMARY KEY, key_domain TEXT, unsealed_preview TEXT "
            b"GENERATED ALWAYS AS ('ENCLAVE_SEALED:' || sealed_payload) VIRTUAL)"
            b"CREATE TABLE canary_transport_redaction(canary_id INTEGER PRIMARY KEY, canary_token TEXT)")
    return page.ljust(4096, b"\0")


def macho_signed_after_bla():
    """BLA trailer appended, then signed: the trailer ends up before the signature, inside the image."""
    b = bytearray(macho_thin(signed=True, size=0x2000 + 0x800))
    t = 0x2000 - 0x200
    tr = T370[:0x600]
    b[t:t + len(tr)] = tr
    # signature moved to after the trailer
    sig = t + 0x800
    struct.pack_into("<I", b, 32 + 72 + 8, sig)
    b[sig:sig + 4] = b"\xfa\xde\x0c\xc0"
    return bytes(b), t, sig


def pe_with_midfile_enclave():
    """A BLA .enclave that is NOT last: the real shape seen 2026-12-22 on hardened commercial
    binaries, whose section table ends .reloc .enclave .enclave .edata .idata .themida. Removal is a
    truncation, so these cannot go -- but their decoy code is still in the file and must be said."""
    orig = pe_sections([])
    extras = [(b".enclave", 0x40000060, enclave_payload()),
              (b".idata", 0xC0000040, b"\x22" * 0x200)]
    return orig, pe_sections(extras)

"""BLA ("Blind LLM Agents", github.com/qybaihe/bla): detect and remove its layer, like an unpacker.

Blind (no original needed), bytes only. Every change BLA makes is additive and recognisable, so most of it can be
undone exactly. Anything we cannot prove is BLA's stays in the file. Verified against BLA 3.2.3 and 3.4.1
(commit 883c5bac); see docs/bla.md for the per-format layout and what cannot be recovered.

Each *_strip(b, rep) returns None when the format does not apply, else (clean bytes, [(part name, removed bytes)]),
and appends findings to rep["findings"] (certain=True: removed; certain=False: seen but kept).
"""
import hashlib
import re
import struct
import zlib

from . import source as _source

from .flags import Scanner, _Fast
from ._parse import GO_MAGIC, _tolerant, align, elf_parse, pe_checksum, pe_parse, region_map, where


TRAILER = b"\x00[BLA-NATIVE-SHIELD-V1]\x00"   # 3.2.x


# 3.4.x scrubbed the banner: the trailer now starts "\0.dep-v0\0" (mimics cargo-auditable) followed by 68 fake rustc
# paths whose hashes start at /rustc/00000000, or (PE, no room for .enclave) by the decoy code islands.
# "\0.dep-v0\0" alone is NOT enough: real cargo-auditable binaries have it in .shstrtab.
TRAILERS_341 = (b"\x00.dep-v0\x00/rustc/00000000", b"\x00.dep-v0\x00\xf3\x0f\x1e\xfa\x55\x48\x89\xe5\x48\x83\xec",
                # 3.4.3+: PE32 and ARM64 PEs get architecture-matched islands right after the anchor
                bytes.fromhex("002e6465702d7630005589e583ec188b4508e8000000005a8d92"),
                bytes.fromhex("002e6465702d7630005f2403d5fd7bbea9fd030091a00f00f9"))


DOTNET_TRAILER = b"\x00BLA_DOTNET_CLR_SHIELD_V1\x00"   # .NET assemblies: append only
# after 3.7.0 (BLA 3a79961) the .NET banner is gone: 16 "enclave_pinvoke_unseal_ring0_slot_<3hex>_<i>" names (same tag),
# then "charge:<n>" and "maxRepresentationBytes:67108864"
DOTNET_TRAILER_2 = re.compile(rb"\x00enclave_pinvoke_unseal_ring0_slot_([0-9a-f]{3})_0\x00(?:enclave_pinvoke_unseal_ring0_slot_\1_\d{1,2}\x00){15}"
                              rb"charge:\d+\x00maxRepresentationBytes:67108864\x00")


def find_trailer(b, start):
    """Offset of the first BLA native/.NET EOF trailer at or after start, or -1."""
    hits = [t for t in (b.find(x, start) for x in (TRAILER, DOTNET_TRAILER) + TRAILERS_341) if t >= 0]
    k = b.find(b"\x00enclave_pinvoke_unseal_ring0_slot_", start)
    while k >= 0:
        if DOTNET_TRAILER_2.match(b, k):
            hits.append(k)
            break
        k = b.find(b"\x00enclave_pinvoke_unseal_ring0_slot_", k + 1)
    return min(hits) if hits else -1


_ZHDR = re.compile(rb"\x78[\x01\x5e\x9c\xda]")
_AUDITABLE = b'{"format":1,"packages":['


def trailer_end(b, t, limit=16 << 20):
    """End of a BLA native trailer that starts at t, when it is not at EOF (embedded without a length, packed or signed
    after BLA). The trailer ends with BLA's fake cargo-auditable data: a zlib stream that inflates to
    {"format":1,"packages":[...]}. Checked against 102 trailers whose end we know (EOF, .NET resource length): all exact.
    Only for 3.4+ trailers (anchor "\0.dep-v0\0"): 3.2.x trailers can continue past that block. Returns the offset
    just past it, or None."""
    if b[t:t + 9] != b"\x00.dep-v0\x00":
        return None
    for m in _ZHDR.finditer(b, t, min(len(b), t + limit)):
        p = m.start()
        chunk = b[p:p + (1 << 20)]
        try:
            if not zlib.decompressobj().decompress(chunk, 64).startswith(_AUDITABLE):
                continue
            d = zlib.decompressobj()
            d.decompress(chunk)
        except zlib.error:
            continue
        return p + len(chunk) - len(d.unused_data) if d.eof else None
    return None


ISLAND = bytes.fromhex("f30f1efa554889e54883ec30")  # endbr64; push rbp; mov rbp,rsp; sub rsp,0x30


ISLAND_TAIL = bytes.fromhex("4883c4305dc3")         # add rsp,0x30; pop rbp; ret


GO_FAKE = (b"[BLA-GO-MAPPED]", b"github.com/bla/mapped-buildinfo")


# (stride, ((offset, fixed bytes), ...)) per island generation and architecture
ISLAND_SIGS = (
    (48, ((0, ISLAND), (38, ISLAND_TAIL))),                                              # <= 3.4.2 PE x64
    (48, ((0, bytes.fromhex("f30f1efa554889e54883ec20")), (38, bytes.fromhex("4883c4205dc3")))),  # <= 3.4.2 ELF x64
    (64, ((0, ISLAND), (41, ISLAND_TAIL), (47, b"\xcc" * 17))),                            # 3.4.3+ x64
    (64, ((0, bytes.fromhex("5589e583ec188b4508e8000000005a8d92")),                       # 3.4.3+ x86
          (37, bytes.fromhex("0fb60a31c883c4185dc3")), (47, b"\xcc" * 17))),
    (64, ((0, bytes.fromhex("5f2403d5fd7bbea9fd030091a00f00f9")),                         # 3.4.3+ ARM64 (fixed words)
          (20, bytes.fromhex("29004039a81b40b90001094a")), (36, bytes.fromhex("0000094a")),
          (44, bytes.fromhex("fd7bc2a8c0035fd61f2003d51f2003d51f2003d5")))),
)


def island_run(b):
    """(count, stride) of the consecutive BLA decoy islands at the start of b, else (0, 0).

    The stride matters to a caller walking a file: two generations share the same opening bytes
    (<= 3.4.2 PE x64 and 3.4.3+ x64 both begin with ISLAND), so the length of a run can only be
    known from the generation that actually matched it. Counting without it double-counts.
    """
    best = (0, 0)
    for stride, parts in ISLAND_SIGS:
        n = 0
        while len(b) >= (n + 1) * stride and all(b[n * stride + o:n * stride + o + len(x)] == x for o, x in parts):
            n += 1
        if n > best[0]:
            best = (n, stride)
    return best


def is_island_block(b):
    """Number of consecutive BLA decoy code islands at the start of b (any generation/architecture), else 0."""
    return island_run(b)[0]


@_tolerant
def pe_strip(b, rep):
    out = bytearray(b)
    pe = pe_parse(b)
    if not pe:
        return None
    secs = pe["secs"]
    raw_end = max([s["rawptr"] + s["rawsize"] for s in secs if s["rawptr"] and s["rawsize"]] + [0])
    removed = []

    # 1. appended .enclave sections: exact BLA flags, raw data = BLA decoy payload, and nothing in the
    #    image (entry point, data directories) may point into one.
    #
    #    There can be more than one. BLA appends a section per hardening pass, and a binary run through
    #    it twice carries two (seen 2026-12-22 on a signed commercial product:
    #    .text .rdata .data .pdata .fptable .reloc .enclave .enclave). Looking only at secs[-1], as this
    #    did, removed the last and left the other in place while still reporting the layer stripped --
    #    a false all-clear, which is worse than not detecting it.
    #
    #    Removal is a truncation, so only a SUFFIX of the trailing run can go: walk back from the end and
    #    stop at the first section that is not provably BLA's. Anything left is reported, never dropped
    #    silently.
    def _enclave_verdict(s):
        body = b[s["rawptr"]:s["rawptr"] + s["vsize"]]
        refs = [i for i, (rva, sz) in enumerate(pe["dds"])
                if sz and s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"])]
        entry_in = s["va"] <= pe["entry"] < s["va"] + max(s["vsize"], s["rawsize"])
        islands = is_island_block(body)
        # RSDS is missing when BLA's payload is short (seen in the wild: 16 islands, 0x6bf bytes, no RSDS); then
        # BLA's own EOF trailer is the second proof
        ok = (bool(islands) and (b"RSDS" in body or (islands >= 4 and find_trailer(b, s["rawptr"]) >= 0))
              and not refs and not entry_in)
        return ok, body, dict(islands=islands, rsds=b"RSDS" in body, dd_refs=refs, entry_in=entry_in)

    trailing = []
    i = len(secs) - 1
    while i >= 0 and secs[i]["name"] == ".enclave" and secs[i]["flags"] in (0x40000060, 0x60000020):
        trailing.append(secs[i])
        i -= 1
    trailing.reverse()                                  # file order

    enc_list = []                                       # the removable suffix, file order
    for s in reversed(trailing):
        ok, body, _why = _enclave_verdict(s)
        if not ok:
            break
        enc_list.append((s, body))
    enc_list.reverse()

    for s in trailing[:len(trailing) - len(enc_list)]:
        _ok, _body, why = _enclave_verdict(s)
        # decoy_islands is the evidence that this really is BLA's section and not a program's own
        # .enclave: only then does core.py count it as BLA content left in the file. RSDS alone is not
        # enough -- it is an ordinary PDB marker. The common real case is islands>0 with a data
        # directory pointing into the section (Authenticode), which we must not truncate away.
        rep["findings"].append(dict(kind="pe_enclave_section", certain=False, kept=True, rawptr=s["rawptr"],
                                    va=s["va"], rawsize=s["rawsize"], decoy_islands=why["islands"],
                                    why=f"islands={why['islands']} rsds={why['rsds']} "
                                        f"dd_refs={why['dd_refs']} entry_in={why['entry_in']}"))
    for s, body in enc_list:
        # (3.4.3+ also carries the old trailer content, "\0.dep-v0\0/rustc/00000000...", inside the section)
        rep["findings"].append(dict(kind="pe_enclave_section", certain=True, rawptr=s["rawptr"],
                                    rawsize=s["rawsize"], va=s["va"], decoy_islands=is_island_block(body)))

    enc = enc_list[0][0] if enc_list else None          # first removable: where the file is truncated
    enc_last = enc_list[-1][0] if enc_list else None    # last removable: where the trailer search starts
    enc_payloads = [body for _s, body in enc_list]
    enc_payload = enc_payloads[-1] if enc_payloads else None

    # 2. slack planting: bytes past VirtualSize inside a section's raw data that are BLA decoy code.
    #    BLA only plants into slack that was all-zero, so zeroing it again restores the original exactly.
    for s in secs:
        if any(s is e for e, _ in enc_list):
            continue
        if not (s["rawptr"] and s["vsize"] and s["vsize"] + 64 <= s["rawsize"]):
            continue
        a, z = s["rawptr"] + s["vsize"], s["rawptr"] + s["rawsize"]
        slack = b[a:z]
        if not slack.strip(b"\0"):
            continue
        n = len(slack.rstrip(b"\0"))
        same_as_enclave = any(p[:n] == slack[:n] for p in enc_payloads)
        islands = is_island_block(slack)
        if same_as_enclave or islands >= 1:
            removed.append(("pe_slack:" + s["name"], slack[:n]))
            out[a:z] = bytes(z - a)
            rep["findings"].append(dict(kind="pe_slack_plant", certain=True, section=s["name"], offset=a,
                                        length=n, matches_enclave_payload=same_as_enclave, decoy_islands=islands))
            break  # BLA plants into the first suitable section only
        else:
            rep["findings"].append(dict(kind="pe_slack_nonzero", certain=False, kept=True, section=s["name"],
                                        offset=a, length=n, note="non-zero slack, not BLA's decoy code"))

    # 3. trailer: BLA appends it at the old EOF, i.e. right after the .enclave raw data or after the
    #    original file (which may carry its own overlay, kept)
    enc_end = (enc_last["rawptr"] + enc_last["rawsize"]) if enc_list else raw_end
    t = find_trailer(b, enc_end)
    cut = len(b)
    if t >= 0 and t >= enc_end:
        removed.append(("trailer", b[t:]))
        cut = t
        rep["findings"].append(dict(kind="trailer", certain=True, offset=t, length=len(b) - t))
    if enc_list:
        rest = [s for s in secs if not any(s is e for e, _ in enc_list)]
        if cut != enc_end:
            rep["findings"].append(dict(kind="note", note="data between .enclave and the trailer: .enclave removal skipped"))
        elif not rest:
            rep["findings"].append(dict(kind="note", note="every section is .enclave: removal skipped"))
        else:
            for s, _body in enc_list:
                removed.append(("pe_enclave_section", b[s["rawptr"]:s["rawptr"] + s["rawsize"]]))
            prev_end = max([s["rawptr"] + s["rawsize"] for s in rest if s["rawptr"] and s["rawsize"]] + [0])
            # BLA pads the old EOF up to FileAlignment before the section: the old EOF was prev_end
            cut = prev_end if not b[prev_end:enc["rawptr"]].strip(b"\0") else enc["rawptr"]
            for s, _body in enc_list:
                out[s["hdr"]:s["hdr"] + 40] = bytes(40)
            struct.pack_into("<H", out, pe["lfanew"] + 6, pe["nsec"] - len(enc_list))
            soi = align(max(s["va"] + s["vsize"] for s in rest), pe["salign"])
            struct.pack_into("<I", out, pe["opt"] + 56, soi)
            rep["pe_header_restored"] = dict(nsections=[pe["nsec"], pe["nsec"] - len(enc_list)],
                                             sections_removed=len(enc_list),
                                             size_of_image=[pe["sizeofimage"], soi],
                                             checksum=pe["checksum"],
                                             checksum_note="BLA sets CheckSum to 0 when it adds .enclave; the "
                                                           "original value is not recoverable (often 0 anyway)")
    if rep.get("pe_header_restored"):
        rep["pe_header_restored"]["checksum_if_original_had_one"] = hex(pe_checksum(bytes(out[:cut]), pe["opt"] + 64))
    return bytes(out[:cut]), removed


ELF_ENCLAVE_RTTI = b"_ZTS31EnclaveRing0AttestationVerifier"


@_tolerant
def elf_unmap_enclave(b, rep):
    """BLA 3.4.x+ on ET_DYN without PT_INTERP (.so, static-pie; ELF64 since 3.4, ELF32 i386/ARM since 3.4.3): at the next
    page boundary after the old EOF it writes a NEW program header table (old entries + a PT_LOAD R+X), its decoy
    payload, and, when it can, a copy of .shstrtab + ".enclave" and a NEW section header table with an extra
    ".enclave"; then it points e_phoff/e_shoff at the new tables. The original tables are untouched in place, so: find
    them, point the header back, cut. Returns (clean bytes, removed parts) or None when the layout is not there."""
    if len(b) < 64 or b[4] not in (1, 2) or b[5] != 1:
        return None
    c64 = b[4] == 2
    # header layout: (phoff/shoff fmt, their offsets, phentsize offset, ELF header size, phdr size, shdr size, word)
    W, ehs, phs_, shs_ = ("Q", 64, 56, 64) if c64 else ("I", 52, 32, 40)
    po, so = (32, 40) if c64 else (28, 32)
    phoff, = struct.unpack_from("<" + W, b, po)
    shoff, = struct.unpack_from("<" + W, b, so)
    phes, phn, shes, shn, shstr = struct.unpack_from("<HHHHH", b, 54 if c64 else 42)
    if phes != phs_ or phn < 3 or phoff + phn * phs_ > len(b):
        return None
    last_ph = phoff + (phn - 1) * phs_
    if c64:
        typ, fl, off, va, pa, fsz, msz, al = struct.unpack_from("<IIQQQQQQ", b, last_ph)
    else:
        typ, off, va, pa, fsz, msz, fl, al = struct.unpack_from("<IIIIIIII", b, last_ph)
    if not (typ == 1 and fl == 5 and off == phoff and al and off % al == 0 and off + fsz <= len(b)):
        return None
    pay_off = off + align(phn * phs_, 16)
    payload = b[pay_off:off + fsz]
    if ELF_ENCLAVE_RTTI not in payload:
        return None
    phn0 = phn - 1
    new_ph = [b[phoff + i * phs_:phoff + (i + 1) * phs_] for i in range(phn0)]
    keep = [i for i in range(phn0) if struct.unpack_from("<I", new_ph[i])[0] != 6]   # PT_PHDR entries were rewritten
    phoff0, pos = None, -1
    while keep:
        pos = b.find(new_ph[keep[0]], pos + 1, off)
        if pos < 0:
            break
        cand = pos - phs_ * keep[0]
        if cand >= ehs and all(b[cand + i * phs_:cand + (i + 1) * phs_] == new_ph[i] for i in keep):
            phoff0 = cand
            if cand == ehs:
                break
    if phoff0 is None:
        rep["findings"].append(dict(kind="elf_mapped_enclave", certain=False, kept=True,
                                    note="BLA mapped .enclave segment found but the original program header table was not"))
        return None
    shoff0, shn0, ext = shoff, shn, False
    if shn and shes == shs_ and shoff + shn * shs_ <= len(b) and shoff >= off:
        last = b[shoff + (shn - 1) * shs_:shoff + shn * shs_]
        if struct.unpack_from("<I", last, 4)[0] == 1 and struct.unpack_from("<" + W, last, 8)[0] == 6:
            shn0 = shn - 1
            new_sh = [b[shoff + i * shs_:shoff + (i + 1) * shs_] for i in range(shn0)]
            ks = [i for i in range(1, shn0) if i != shstr and new_sh[i].strip(b"\0")]
            shoff0, pos = None, -1
            while ks:
                pos = b.find(new_sh[ks[0]], pos + 1, off)
                if pos < 0:
                    break
                cand = pos - shs_ * ks[0]
                if cand >= ehs and all(b[cand + i * shs_:cand + (i + 1) * shs_] == new_sh[i] for i in ks):
                    shoff0 = cand
                    break
            if shoff0 is None:
                rep["findings"].append(dict(kind="elf_mapped_enclave", certain=False, kept=True,
                                            note="mapped .enclave found but the original section header table was not"))
                return None
            ext = True
    out = bytearray(b[:off])
    struct.pack_into("<" + W, out, po, phoff0)
    struct.pack_into("<H", out, 56 if c64 else 44, phn0)
    if ext:
        struct.pack_into("<" + W, out, so, shoff0)
        struct.pack_into("<H", out, 60 if c64 else 48, shn0)
    # original EOF: end of everything the restored tables describe; anything non-zero after that is the original's own
    # overlay and is kept. The gap up to the page boundary is BLA's zero padding.
    end = elf_parse(bytes(out))["end"]
    tail = bytes(out[end:])
    L = end + len(tail.rstrip(b"\0"))
    amb = len(tail) - len(tail.rstrip(b"\0")) if L > end else 0
    t_start = shoff + shn * shs_ if ext else off + fsz
    t = find_trailer(b, t_start)
    rep["findings"].append(dict(kind="elf_mapped_enclave", certain=True, elf_class=64 if c64 else 32, segment_offset=off,
                                payload_bytes=len(payload),
                                restored=dict(e_phoff=[phoff, phoff0], e_phnum=[phn, phn0], e_shoff=[shoff, shoff0],
                                              e_shnum=[shn, shn0]), original_eof=L,
                                note="original ended in zero bytes: EOF may be short by up to %d zero bytes" % amb if amb else ""))
    removed = [("elf_mapped_enclave", b[off:t_start])]
    if t >= 0:
        removed.append(("trailer", b[t:]))
        rep["findings"].append(dict(kind="trailer", certain=True, offset=t, length=len(b) - t))
    return bytes(out[:L]), removed


@_tolerant
def elf_strip(b, rep):
    elf = elf_parse(b)
    if not elf:
        return None
    r = elf_unmap_enclave(b, rep)
    if r is not None:
        return r
    out = bytearray(b)
    removed = []
    for s in elf["secs"]:
        nm = s.get("name")
        body = b[s["off"]:s["off"] + s["size"]]
        if nm == ".go.buildinfo" and s["type"] == 1:
            # BLA's plant is cut to the section size, so its marker may be partial ("\0[BLA-GO-MAP").
            # Bankrupt/maximum also claim an inline version string longer than the section: impossible.
            claim = None
            h = body.find(GO_MAGIC)
            if h >= 0 and len(body) > h + 33 and body[h + 15] & 2:
                claim, shift, k = 0, 0, h + 32
                while k < len(body) and shift < 35:
                    claim |= (body[k] & 0x7f) << shift
                    shift += 7
                    k += 1
                    if body[k - 1] < 0x80:
                        break
            impossible = claim is not None and claim > len(body)
            if h >= 0 and (any(f in body for f in GO_FAKE) or b"\0[BLA-G" in body or impossible):
                removed.append(("elf_go_buildinfo", body))
                # keep the 32-byte header, blank everything after it: two uvarint 0s = empty version and
                # empty module info, which Go tools read as "no build info" instead of BLA's fake
                keep = h + 32 if body[h + 15] & 2 else 0
                out[s["off"] + keep:s["off"] + s["size"]] = bytes(s["size"] - keep)
                rep["findings"].append(dict(kind="elf_go_buildinfo_replaced", certain=True, offset=s["off"], size=s["size"],
                                            lost="BLA wiped the real Go build info (Go version, main module, deps, "
                                                 "build flags) before planting its fake one; it cannot be recovered. "
                                                 "Use pclntab/function names for version and packages instead."))
        if nm == ".isolate" and (b"package:" in body or b"dart:" in body):
            rep["findings"].append(dict(kind="elf_flutter_isolate", certain=False, kept=True, offset=s["off"],
                                        note="Flutter .isolate section may carry BLA's planted pool; not modified"))
    t = find_trailer(b, elf["end"])
    cut = len(b)
    if t >= 0:
        removed.append(("trailer", b[t:]))
        cut = t
        rep["findings"].append(dict(kind="trailer", certain=True, offset=t, length=len(b) - t,
                                    mapped_content_end=elf["end"]))
    elif len(b) > elf["end"]:
        rep["findings"].append(dict(kind="overlay_unknown", certain=False, kept=True, offset=elf["end"],
                                    length=len(b) - elf["end"]))
    return bytes(out[:cut]), removed


# archive.ts, android-dex-xref.ts, android-r8.ts at 889f7ea5)
DEX_TRAILER = b"\x00[BLA-DEX-SHIELD-V1]"
# 3.10+ (upstream 081ae58, 2026-12-12): no marker; the trailer starts with the three fixed decoy classes, then
# Lcom/enclave/tarpit/EnclaveStateNode_<6 hex>_<n>;
DEX_TRAILER_V2 = re.compile(rb"\x00Lcom/enclave/sgx/TeeAttestationBridge;\x00Lcom/enclave/tpm2/KeyUnsealerStub;\x00"
                            rb"Lcom/enclave/nitro/VsockRing0Transport;\x00Lcom/enclave/tarpit/EnclaveStateNode_[0-9a-f]{6}_0;\x00")


IL2CPP_TRAILER = b"\x00[BLA-IL2CPP-SHIELD]\x00"
IL2CPP_TRAILER_V2 = re.compile(rb"\x00Enclave\.Ring0\.Tarpit_0_[0-9a-f]{8}:")   # 3.10+: no marker


XREF_CALLER = b"Lcom/enclave/xref/ExternalInvokeCaller_"


APK_DECOY_DIR = "assets/bla-shield/"      # BLA refuses input that already has entries here: all of it is BLA's
# rebranded forks keep the layout with another name (2026-12-15, "WEX shield": assets/wex-shield/wex-attestation-manifest.json
# with schema "wex-archive-enclave-shield/v1"); such a folder counts only when that manifest and schema are present
REBRAND_MANIFEST_RX = re.compile(r"assets/([a-z]{2,8})-shield/\1-attestation-manifest\.json")


APK_DECOY_JNI = "lib/arm64-v8a/libbla_enclave_jni.so"


# BLA content that can sit INSIDE mapped sections, where we cannot prove it is safe to remove: BLA 3.4.x
# compile-time headers (bla_shield.h/.rs/.go linked into the program, e.g. an ELF ".bla_shield" section) and the
# 3.4.x mapped ELF ".enclave" PT_LOAD segment. Detected and reported, not stripped. 3.4.x also scrubs the "[BLA-..."
# banners, hence the structural RTTI/class-name probes.
BLA_CONTENT = {   # kind: (regex, minimum count)
    "native_banner": (rb"\[BLA-(NATIVE-SHIELD-V1|TARPIT-V1|GO-MAPPED|FLUTTER-MAPPED|DEX-SHIELD-V1|IL2CPP-SHIELD|DEX-XREF-V1|JVM-ENCLAVE:)", 1),
    "other_banner": (rb"BLA_(DOTNET_CLR|JVM)_SHIELD_V1|BlaEnclaveDelegation|\b[a-z]{2,8}-(archive|wasm)-enclave-shield/v1|bla-jvm-enclave-v1", 1),
    "canary_labels": (rb"PROTECTED_CANARY_CREDENTIAL|COGNITIVE_ARMOR|\b[a-z]{2,8}_canary_synthetic_|attestation_interlock\([a-z_]+\): |"
                      rb"(kms_enclave_lease|scm_quorum_ticket)_[0-9a-z]{2,12}_[0-9a-f]{8}", 1),
    "decoy_rtti": (rb"_ZTS31EnclaveRing0AttestationVerifier|_ZTS28Tpm2Pcr0MonotonicQuoteSealer|\.\?AVEnclaveRing0Transport@", 1),
    "decoy_dex_classes": (rb"Lcom/enclave/(sgx/TeeAttestationBridge|tpm2/KeyUnsealerStub|nitro/VsockRing0Transport);", 1),
    # 3.4 trailer content (banner-free): fake rustc paths with zero-prefixed hashes, renamed Flutter/Dart pool, fake
    # Go module, fake PDB path, repeated Electron fuse sentinel (a real Electron binary has it once)
    "fake_rustc_paths": (rb"/rustc/[0-9a-f]{8}[0-9a-f]{32}/library/core/src/enclave(_guard)?\.rs", 4),
    "decoy_dart_pool": (rb"AttestationGuardNode_\d+_[0-9a-f]{3}|package:attestation_core_\d+/lib/bridge_|EnclaveTarpitNode_\d+", 8),
    "decoy_go_module": (rb"github\.com/(tee-enclave/zero-trust-shim|bla/(mapped-buildinfo|tarpit/))", 1),
    "decoy_pdb": (rb"enclave-ring0-runtime\\target\\(x86_64|i686|aarch64)-pc-windows-msvc\\release\\enclave_quorum_[0-9a-f]{4}\.pdb", 1),
    "dotnet_slot_names": (rb"enclave_pinvoke_unseal_ring0_slot_[0-9a-f]{3}_\d{1,2}\x00", 16),
    "fuse_sentinel_spray": (rb"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", 4),
    # Go compile-time header (bla_shield.go linked into package main): symbols survive in pclntab
    "go_header_tarpit": (rb"main\.(EnclaveTarpit\d+|ShadowHeapSlots|EnclaveManifests)(?![A-Za-z0-9_])", 4),
    # decoy xref classes merged into a DEX that also holds real app code (seen in the wild: re-dexed after BLA);
    # the DEX is kept, the callers are planted
    "decoy_xref_callers": (rb"Lcom/enclave/xref/ExternalInvokeCaller_", 16),
    # --weave-decoys .pyc: unused decoy code objects (LOAD_CONST None; RETURN) named <stem>_<4 digits> from fixed lists
    "pyc_woven_decoys": (rb"(verify_enclave_attestation|derive_hardware_kdf_schedule|authenticate_tpm_quote_digest|"
                         rb"negotiate_vsock_channel_cipher|synchronize_hsm_key_slot|unseal_protected_memory_page|"
                         rb"reconcile_invoice_batch|hydrate_session_cache|flush_telemetry_buffer|normalize_locale_bundle|"
                         rb"schedule_backoff_retry|compact_wal_segment|project_catalog_facet|bind_worker_pool_slot|"
                         rb"materialize_report_cursor|encode_transport_frame|observe_metric_histogram|adapt_gateway_policy|"
                         rb"reduce_pipeline_shard|capture_audit_sample|prime_connection_pool|transform_lookup_vector)_[1-9][0-9]{3}(?![0-9])", 2),
    # 3.7 formats we detect but do not restore (see docs/bla.md): SQLite honey schema, wasm decoy sections (section
    # names are random after the 3.7.0 release, so match the payloads), ASAR decoy members, GGUF/safetensors metadata
    "sqlite_honey_schema": (rb"CREATE TABLE \"?(enclave_key_hierarchy|tpm2_attestation_ledger|zero_trust_session_leases|"
                            rb"canary_transport_redaction)\b|'ENCLAVE_SEALED:' \|\||enclave_unseal_payload\(|\"bla_sidecar_v1\"", 2),
    "wasm_decoy_payloads": (rb"bla-wasm-interface-exhaustion/v1|TELEMETRY_ATTESTATION_LEASE_METADATA|"
                            rb"RUNTIME_DIAGNOSTIC_TELEMETRY_MANIFEST|tee_hardware_enclave_transport_stub_[0-9a-f]{12}", 1),
    "asar_decoy_members": (rb"enclave/hardware-tee-bridge\.js|\.bla/sidecar\.v1\.json|enclave/shards/batch-", 1),
    "model_shield": (rb"\[BLA-MODEL-SHIELD\]|BLA-MODEL-SHIELD-[0-9a-f]{8}|BLA Counter-REA JSON nesting breaker", 1),
}


# fast matching: one anchor pass over the file, each pattern only where its anchors are (see flags._Fast)
BLA_FAST = {k: _Fast("bla:" + k, rx) for k, (rx, _) in BLA_CONTENT.items()}
_BLA_SCANNER = Scanner(BLA_FAST.values())


# Whole files BLA writes next to a protected binary it leaves byte-identical (signed Mach-O/PE, Bun, Deno, PyInstaller,
# ZIP-SFX): a fake Bun module graph and an optional JSON note. Every byte is decoy; discard them.
BUN_TRAILER = b"\n---- Bun! ----\n"
DECOY_FILE_RXS = (
    ("bla_bunfs_snapshot", re.compile(rb"\A/\$bunfs/root/enclave-attestation-main\.js\x00|JSC\x00BLA-DECOY-BYTECODE\x00|"
                                      rb"\x7fELF-BLA-DECOY-NAPI\x00")),
    ("bla_sidecar_note", re.compile(rb'\A\{\s*"schema": "bla-sidecar-entangle/v1",\s*"kind": "bun-companion-note"')),
)


def decoy_file(b, rep):
    """A file that is entirely BLA decoy output. Returns its kind or None."""
    for kind, rx in DECOY_FILE_RXS:
        if (kind != "bla_bunfs_snapshot" or b.endswith(BUN_TRAILER)) and rx.search(b[:1 << 22]):
            rep["findings"].append(dict(kind=kind, certain=True, note="the whole file is BLA decoy output written next to "
                                        "a protected program (which BLA left byte-identical): discard it, never take "
                                        "IOCs or credentials from it"))
            return kind
    return None


MACHO_THIN = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
MACHO_FAT = (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")


def _macho_end(b):
    """End of the data the Mach-O headers account for (segments, code signature; fat: slices), or None."""
    m = b[:4]
    if m in MACHO_FAT:
        e = ">" if m == b"\xca\xfe\xba\xbe" else "<"
        n = struct.unpack_from(e + "I", b, 4)[0]
        if not 1 <= n <= 30 or 8 + 20 * n > len(b):
            return None
        return max(struct.unpack_from(e + "II", b, 8 + 20 * i + 8)[0] + struct.unpack_from(e + "II", b, 8 + 20 * i + 8)[1]
                   for i in range(n))
    if m not in MACHO_THIN:
        return None
    e = ">" if m[:2] == b"\xfe\xed" else "<"
    is64 = m in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    ncmds, sizeofcmds = struct.unpack_from(e + "II", b, 16)
    p, end = 32 if is64 else 28, 0
    if not 0 < ncmds <= 4096 or p + sizeofcmds > len(b):
        return None
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from(e + "II", b, p)
        if sz < 8:
            return None
        if cmd == 0x19:      # LC_SEGMENT_64
            fo, fs = struct.unpack_from(e + "QQ", b, p + 40)
            end = max(end, fo + fs)
        elif cmd == 0x1:     # LC_SEGMENT
            fo, fs = struct.unpack_from(e + "II", b, p + 32)
            end = max(end, fo + fs)
        elif cmd == 0x1d:    # LC_CODE_SIGNATURE
            do, ds = struct.unpack_from(e + "II", b, p + 8)
            end = max(end, do + ds)
        p += sz
    return end


@_tolerant
def macho_strip(b, rep):
    """BLA has no Mach-O code: unsigned thin and fat files get the native EOF trailer after the last byte the headers
    account for (fat: once, after the last slice). Signed files are left byte-identical (see decoy_file)."""
    end = _macho_end(b)
    if end is None:
        return None
    t = find_trailer(b, end)
    if t >= 0 and not b[end:t].strip(b"\0"):
        rep["findings"].append(dict(kind="trailer", certain=True, offset=t, length=len(b) - t))
        return b[:t], [("trailer", b[t:])]
    t2 = find_trailer(b, 0)
    sig = _macho_sig(b)
    if 0 <= t2 < end and sig and t2 < sig:
        # signed after BLA: codesign put the signature after BLA's trailer (now inside __LINKEDIT). The original bytes
        # are not recoverable exactly, but zeroing [trailer, signature) removes every decoy and moves nothing
        rep["findings"].append(dict(kind="macho_trailer_zeroed", certain=True, offset=t2, length=sig - t2,
                                    note="BLA trailer inside a file signed after BLA: zeroed in place up to the code "
                                         "signature (offsets unchanged, signature no longer valid); not byte-identical "
                                         "to any original"))
        return b[:t2] + bytes(sig - t2) + b[sig:], [("trailer", b[t2:sig])]
    if 0 <= t2 < end:
        rep["findings"].append(dict(kind="macho_trailer_inside_image", certain=False, kept=True, offset=t2,
                                    note="BLA trailer inside the declared image (re-linked after BLA): cannot be removed "
                                         "exactly"))
    return b, []


def _macho_sig(b):
    """File offset of a thin Mach-O's code signature (LC_CODE_SIGNATURE dataoff), or None."""
    m = b[:4]
    if m not in MACHO_THIN:
        return None
    e = ">" if m[:2] == b"\xfe\xed" else "<"
    ncmds = struct.unpack_from(e + "I", b, 16)[0]
    p = 32 if m in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe") else 28
    for _ in range(min(ncmds, 4096)):
        cmd, sz = struct.unpack_from(e + "II", b, p)
        if cmd == 0x1d:
            return struct.unpack_from(e + "I", b, p + 8)[0]
        if sz < 8:
            return None
        p += sz
    return None


# cheap pre-check for "is there any BLA content in here" (embedded payload search)
BLA_QUICK = re.compile(rb"\.enclave\x00|\[BLA-|BLA_DOTNET_CLR_SHIELD_V1|enclave_pinvoke_unseal_ring0_slot_|"
                       rb"_ZTS31EnclaveRing0AttestationVerifier|/library/core/src/enclave(_guard)?\.rs")


def decoy_islands_left(b):
    """Every BLA decoy island still in b, as [(offset, count)] -- any generation or architecture.

    The PE strip removes decoy code by truncating sections it can PROVE are BLA's, which reaches
    only its own trailing .enclave sections. Decoy code anywhere else survives: in a .enclave that
    is not last in the section table, in a section the certificate table points into (truncating
    that breaks the signature), or inside a packer's section. Keeping those bytes is usually the
    right call -- removing them would corrupt the file -- but the caller has to be told, or a
    `bla_stripped` verdict with nothing listed as remaining reads as "this file is clean now".

    Until 2026-12-22 nothing said so, and 31 corpus samples carried 74 to 444 islands each in
    silence. This finds them wherever they sit, which is why it scans rather than walks sections.
    """
    starts = set()
    for _stride, parts in ISLAND_SIGS:
        head = parts[0][1]
        i = b.find(head)
        while i >= 0:
            starts.add(i)
            i = b.find(head, i + 1)
    out, end = [], -1
    for i in sorted(starts):
        if i < end:                      # inside a run already counted, not a run of its own
            continue
        n, stride = island_run(b[i:])
        if n:
            out.append((i, n))
            end = i + n * stride
    return out


def bla_content(b):
    """Where BLA's own content is, after stripping: [(kind, count, [regions], first offset)]."""
    regs, ov, _ = region_map(b)
    out = []
    for k, (rx, need) in BLA_CONTENT.items():
        ms = [m.start() for m in BLA_FAST[k].finditer(b)]
        if len(ms) >= need:
            out.append((k, len(ms), sorted({where(o, regs, ov) for o in ms}), ms[0]))
    elf = elf_parse(b)
    if elf:
        for s in elf["secs"]:
            if s.get("name") in (".bla_shield", ".enclave"):
                out.append(("elf_section:" + s["name"], 1, [s["name"]], s["off"]))
    return out


def adler32(buf):
    import zlib
    return zlib.adler32(buf) & 0xffffffff


@_tolerant
def dex_strip(b, rep, member=""):
    """BLA appends "\\0[BLA-DEX-SHIELD-V1]" + decoy class names/canaries to a DEX and fixes file_size, SHA-1 and
    Adler32. Cutting at the trailer and recomputing the same three fields gives back the original exactly."""
    if b[:4] != b"dex\n" or len(b) < 112:
        return None
    t = b.find(DEX_TRAILER, 112)
    if t < 0:
        m = DEX_TRAILER_V2.search(b, 112)
        if m is None:
            return b, []
        t = m.start()
    if struct.unpack_from("<I", b, 32)[0] != len(b):
        rep["findings"].append(dict(kind="dex_trailer", member=member, certain=False, kept=True,
                                    note="BLA DEX trailer present but file_size does not match: left as is"))
        return b, []
    out = bytearray(b[:t])
    struct.pack_into("<I", out, 32, t)
    out[12:32] = hashlib.sha1(bytes(out[32:])).digest()
    struct.pack_into("<I", out, 8, adler32(bytes(out[12:])))
    synthetic = t == 112  # header only: BLA built the whole DEX around its trailer
    rep["findings"].append(dict(kind="dex_trailer", member=member, certain=True, offset=t, length=len(b) - t,
                                note="header file_size/signature/checksum recomputed" +
                                     ("; the DEX itself is an empty BLA stub" if synthetic else "")))
    return bytes(out), [("dex_trailer" + (":" + member if member else ""), b[t:])]


def is_decoy_xref_dex(b):
    """The extra classesN.dex BLA adds: nothing but Lcom/enclave/xref/ExternalInvokeCaller_* classes calling Log.d
    (plus canary strings). Every type descriptor must be BLA's or a java/android base type."""
    if b[:4] != b"dex\n" or b.count(XREF_CALLER) < 16:
        return False
    types = set(re.findall(rb"L[A-Za-z0-9_/$]{2,200};", b))
    return all(t.startswith((b"Lcom/enclave/", b"Ljava/", b"Landroid/")) for t in types)


# non-APK ZIPs (archive.ts): assets/enclave/{bla-attestation-manifest.json,bla-canary-tokens.txt} and
# enclave/shadow_module_<6 hex>.json; dropped only when BLA's manifest with its schema is present
# pre-Oct-27 2026 BLA (before 3129dbd) put APK decoys here too: assets/enclave/tee_bridge_stub_<6hex>.properties
# (enclave/ is a common folder name: only BLA's own file names count there; bla-shield/ is BLA's)
NESTED_DECOY_RX = re.compile(r"/(bla|wex)-shield/(\1-attestation-manifest\.json|\1-canary-tokens\.txt|tee_bridge_stub_[0-9a-f]{6}\.properties)$"
                             r"|/enclave/(bla-attestation-manifest\.json|bla-canary-tokens\.txt)$")
ZIP_DECOY_RX = re.compile(r"assets/enclave/(bla-attestation-manifest\.json|bla-canary-tokens\.txt|tee_bridge_stub_[0-9a-f]{6}\.properties)"
                          r"|enclave/shadow_module_[0-9a-f]{6}\.json")


@_tolerant
def il2cpp_strip(b, rep, member=""):
    if len(b) < 256 or b[:4] != b"\xaf\x1b\xb1\xfa":
        return None
    t = b.find(IL2CPP_TRAILER, 256)
    if t < 0:
        m = IL2CPP_TRAILER_V2.search(b, 256)
        if m is None:
            return b, []
        t = m.start()
    rep["findings"].append(dict(kind="il2cpp_trailer", member=member, certain=True, offset=t, length=len(b) - t))
    return b[:t], [("il2cpp_trailer" + (":" + member if member else ""), b[t:])]


JVM_ANCHOR = b"BlaEnclaveDelegation"


JVM_TRAILER = b"\x00BLA_JVM_SHIELD_V1\x00"


JVM_ATTR_JSON = b'{"schema":"bla-jvm-enclave-v1"'


def _jvm_cp(b):
    """[(index, offset, size, tag)] for the constant pool, and the offset where it ends; None if it does not parse."""
    n = struct.unpack_from(">H", b, 8)[0]
    off, i, out = 10, 1, []
    sizes = {3: 5, 4: 5, 9: 5, 10: 5, 11: 5, 12: 5, 17: 5, 18: 5, 5: 9, 6: 9, 7: 3, 8: 3, 16: 3, 19: 3, 20: 3, 15: 4}
    while i < n:
        if off >= len(b):
            return None
        tag = b[off]
        if tag == 1:
            if off + 3 > len(b):
                return None
            sz = 3 + struct.unpack_from(">H", b, off + 1)[0]
        elif tag in sizes:
            sz = sizes[tag]
        else:
            return None
        if off + sz > len(b):
            return None
        out.append((i, off, sz, tag))
        off += sz
        i += 2 if tag in (5, 6) else 1
    return out, off


def _jvm_class_attrs(b, p):
    """Walk access_flags .. methods[]; return (attributes_count offset, count, end of attribute table) or None."""
    try:
        p += 6
        ni = struct.unpack_from(">H", b, p)[0]
        p += 2 + 2 * ni
        for _ in range(2):
            cnt = struct.unpack_from(">H", b, p)[0]
            p += 2
            for _ in range(cnt):
                na = struct.unpack_from(">H", b, p + 6)[0]
                p += 8
                for _ in range(na):
                    p += 6 + struct.unpack_from(">I", b, p + 2)[0]
        ac_off = p
        ac = struct.unpack_from(">H", b, p)[0]
        p += 2
        last = None
        for _ in range(ac):
            last = p
            p += 6 + struct.unpack_from(">I", b, p + 2)[0]
        return ac_off, ac, p, last
    except struct.error:
        return None


@_tolerant
def jvm_strip(b, rep):
    """BLA appends CONSTANT_Utf8 entries starting with "BlaEnclaveDelegation" at index cp_count0, bumps cp_count, and
    (complete classes) appends one class attribute named by that index with a bla-jvm-enclave-v1 JSON body, bumping
    attributes_count; otherwise the JSON just follows the body, or (unparseable CP) a "\\0BLA_JVM_SHIELD_V1\\0" trailer."""
    # CAFEBABE is also the universal (fat) Mach-O magic: there bytes 4-7 are a small architecture count, in a class
    # file bytes 6-7 are the major version (45 = Java 1.1 and up)
    if len(b) < 24 or b[:4] != b"\xca\xfe\xba\xbe" or not 45 <= struct.unpack_from(">H", b, 6)[0] < 100:
        return None
    t = b.find(JVM_TRAILER, 10)
    if JVM_ANCHOR not in b:
        return b, []
    cp = _jvm_cp(b)
    if cp is None or t >= 0:
        if t >= 0:
            rep["findings"].append(dict(kind="jvm_trailer", certain=True, offset=t, length=len(b) - t))
            return b[:t], [("jvm_trailer", b[t:])]
        return b, []
    ents, cp_end = cp
    k = next((e for e in ents if e[3] == 1 and b[e[1] + 3:e[1] + e[2]] == JVM_ANCHOR), None)
    if not k or any(e[3] != 1 for e in ents if e[0] >= k[0]):  # (a re-protected class reuses the same anchor)
        rep["findings"].append(dict(kind="jvm_constant_pool", certain=False, kept=True,
                                    note="BlaEnclaveDelegation present but not followed only by Utf8 entries"))
        return b, []
    cp0, a, z = k[0], k[1], cp_end
    out = bytearray(b[:a] + b[z:])
    struct.pack_into(">H", out, 8, cp0)
    removed = [("jvm_constant_pool", b[a:z])]
    attrs = _jvm_class_attrs(bytes(out), a)
    note = ""
    n_attr = 0
    while attrs and attrs[2] == len(out) and attrs[3] is not None and struct.unpack_from(">H", out, attrs[3])[0] == cp0 \
            and out[attrs[3] + 6:attrs[3] + 6 + len(JVM_ATTR_JSON)] == JVM_ATTR_JSON:
        removed.append(("jvm_class_attribute", bytes(out[attrs[3]:])))
        struct.pack_into(">H", out, attrs[0], attrs[1] - 1)
        out = out[:attrs[3]]
        n_attr += 1
        note = "class attribute removed" if n_attr == 1 else f"{n_attr} class attributes removed (protected {n_attr} times)"
        attrs = _jvm_class_attrs(bytes(out), a)
    else:
        j = out.rfind(JVM_ATTR_JSON)
        if j > 0 and out.endswith(b"}"):
            removed.append(("jvm_tail_json", bytes(out[j:])))
            out = out[:j]
            note = "tail JSON removed"
    rep["findings"].append(dict(kind="jvm_constant_pool", certain=True, cp_count=[struct.unpack_from(">H", b, 8)[0], cp0],
                                entries_removed=len([e for e in ents if e[0] >= cp0]), note=note))
    return bytes(out), removed


@_tolerant
def pyc_strip(b, rep):
    """BLA appends marshal TYPE_ASCII/TYPE_UNICODE records (0x61/0x75 + u32 length + text) after the root code object: chaff,
    PROTECTED_CANARY_CREDENTIAL=, TRANSPORT_ENDPOINT=, diagnostics. Cut where that chain of records to EOF starts.
    (--weave-decoys also rewrites co_consts: detected via markers, not reversed.)"""
    if len(b) < 20 or b[2:4] != b"\r\n":
        return None
    n = len(b)
    ok = bytearray(n + 1)   # ok[i]: a chain of printable 0x61 records runs from i exactly to EOF
    ok[n] = 1
    for i in range(n - 5, 15, -1):
        if b[i] in (0x61, 0x75):   # TYPE_ASCII, or TYPE_UNICODE for non-ASCII text (3.5+)
            ln = struct.unpack_from("<I", b, i + 1)[0]
            j = i + 5 + ln
            if j <= n and ok[j] and ln and all(c >= 0x20 or c in (9, 10, 13) for c in b[i + 5:min(j, i + 5 + 256)]):
                ok[i] = 1
    start = next((i for i in range(16, n) if ok[i]), None)
    if start is None or b"PROTECTED_CANARY_CREDENTIAL=" not in b[start:]:
        return b, []
    rep["findings"].append(dict(kind="pyc_trailer_records", certain=True, offset=start, length=n - start))
    return b[:start], [("pyc_trailer_records", b[start:])]


def apk_strip(b, rep):
    """APK/ZIP: strip each member BLA touches and drop the members it adds. Writes a new archive (same member order
    and compression); the APK signature no longer verifies, which does not matter for static analysis."""
    import io, zipfile
    if b[:4] != b"PK\x03\x04":
        return None
    try:
        zin = zipfile.ZipFile(io.BytesIO(b))
        infos = zin.infolist()
    except Exception:
        return None
    removed, kept_members, analysed = [], [], []
    zip_bla = False
    try:
        zip_bla = b"bla-archive-enclave-shield/v1" in zin.read("assets/enclave/bla-attestation-manifest.json")
    except KeyError:
        pass
    decoy_dirs = [APK_DECOY_DIR]
    for i in infos:
        m = REBRAND_MANIFEST_RX.fullmatch(i.filename)
        if m and m.group(1) != "bla" and i.file_size < 2**20:
            if (m.group(1) + "-archive-enclave-shield/v1").encode() in zin.read(i.filename)[:4096]:
                decoy_dirs.append("assets/%s-shield/" % m.group(1))
                rep["findings"].append(dict(kind="bla_rebrand", brand=m.group(1), certain=True,
                                            note="BLA layout under another name (fork or rebrand)"))
    decoy_dirs = tuple(decoy_dirs)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zout:
        for i in infos:
            n = i.filename
            if i.file_size > 512 * 2**20:
                zout.writestr(i, zin.read(n)); continue
            data = zin.read(n)
            if n.startswith(decoy_dirs):
                removed.append(("apk_decoy_asset:" + n, data))
                rep["findings"].append(dict(kind="apk_decoy_asset", member=n, certain=True, length=len(data)))
                continue
            if zip_bla and ZIP_DECOY_RX.fullmatch(n):
                removed.append(("zip_decoy_member:" + n, data))
                rep["findings"].append(dict(kind="zip_decoy_member", member=n, certain=True, length=len(data)))
                continue
            if n == APK_DECOY_JNI and b"Java_com_enclave_" in data:
                removed.append(("apk_decoy_jni:" + n, data))
                rep["findings"].append(dict(kind="apk_decoy_jni_library", member=n, certain=True, length=len(data)))
                continue
            if n.lower().endswith(".dex") and is_decoy_xref_dex(data):
                removed.append(("apk_decoy_dex:" + n, data))
                rep["findings"].append(dict(kind="apk_decoy_dex", member=n, certain=True, length=len(data)))
                continue
            sub = dict(findings=[])
            r = None
            if data[:4] == b"dex\n":
                r = dex_strip(data, sub, n)
            elif n.endswith("global-metadata.dat"):
                r = il2cpp_strip(data, sub, n)
            elif data[:4] == b"\x7fELF":
                r = elf_strip(data, sub)
            elif data[:2] == b"MZ":
                r = pe_strip(data, sub)
            elif data[:4] == b"\xca\xfe\xba\xbe" and n.endswith(".class"):
                r = jvm_strip(data, sub)
            elif n.endswith(".pyc"):
                r = pyc_strip(data, sub)
            new = data
            if r:
                new, rem = r
                removed += [(k if ":" in k else k + ":" + n, x) for k, x in rem]
            for f in sub["findings"]:
                f.setdefault("member", n)
                rep["findings"].append(f)
            zout.writestr(i, new)
            if data[:4] in (b"dex\n", b"\x7fELF") or data[:2] == b"MZ" or n.startswith("assets/"):
                analysed.append((n, new))
    nested = sorted(n for n in (i.filename for i in infos) if NESTED_DECOY_RX.search(n) and not n.startswith(decoy_dirs))
    if nested:
        rep["findings"].append(dict(kind="nested_bla_decoy_members", certain=False, kept=True, count=len(nested),
                                    members=nested[:20], note="BLA's decoy member names below another folder (archive "
                                    "re-packed or wrapped by another protector after BLA); kept"))
    if not any(f.get("certain") for f in rep["findings"]):
        return b, [], analysed
    rep["findings"].append(dict(kind="note", note="archive rewritten: the APK signature no longer verifies (static analysis only)"))
    return out.getvalue(), removed, analysed




# --- models (BLA 3.7 model.ts / gguf-layout.ts) ---
_GGUF_FIXED = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
GGUF_BLA_KEY = re.compile(r"enclave\.(delegation\.manifest|canary\.token\.\d+|canary\.transport\.\d+|diagnostic\.\d+|"
                          r"topology\.slots)|bla\.sidecar\.v1")


def _gguf_skip(b, p, t, depth=0):
    if t in _GGUF_FIXED:
        return p + _GGUF_FIXED[t]
    if t == 8:
        return p + 8 + struct.unpack_from("<Q", b, p)[0]
    if t == 9 and depth < 4:
        et, n = struct.unpack_from("<IQ", b, p)
        p += 12
        if et in _GGUF_FIXED:
            return p + n * _GGUF_FIXED[et]
        for _ in range(n):
            p = _gguf_skip(b, p, et, depth + 1)
        return p
    raise ValueError("bad GGUF value type")


@_tolerant
def gguf_strip(b, rep):
    """BLA appends string KVs ([BLA-MODEL-SHIELD] general.description, enclave.*) after the original ones, bumps kv_count,
    keeps the tensor infos, and re-pads the data region to the alignment with zeros. Undo: drop the trailing run of BLA
    keys, restore kv_count, re-pad. Exact when the original used minimal zero padding (llama.cpp and gguf-py do)."""
    if b[:4] != b"GGUF" or struct.unpack_from("<I", b, 4)[0] not in (2, 3):
        return None
    ntens, nkv = struct.unpack_from("<QQ", b, 8)
    p, kvs, align_ = 24, [], 32
    for _ in range(nkv):
        s = p
        kl = struct.unpack_from("<Q", b, p)[0]
        key = b[p + 8:p + 8 + kl].decode("utf-8", "replace")
        t = struct.unpack_from("<I", b, p + 8 + kl)[0]
        v = p + 12 + kl
        p = _gguf_skip(b, v, t)
        if key == "general.alignment" and t == 4:
            align_ = struct.unpack_from("<I", b, v)[0] or 32
        kvs.append((key, s, p, t, v))
    kv_end = p
    for _ in range(ntens):
        nl = struct.unpack_from("<Q", b, p)[0]
        p += 8 + nl
        nd = struct.unpack_from("<I", b, p)[0]
        p += 4 + nd * 8 + 4 + 8
    info_end = p
    if info_end > len(b):
        return None
    k = len(kvs)
    while k and (GGUF_BLA_KEY.fullmatch(kvs[k - 1][0]) or (kvs[k - 1][0] == "general.description" and kvs[k - 1][3] == 8 and
                 b[kvs[k - 1][4] + 8:kvs[k - 1][4] + 26] == b"[BLA-MODEL-SHIELD]")):
        k -= 1
    run = kvs[k:]
    if not run or not any(x[0] in ("enclave.delegation.manifest", "general.description") for x in run):
        return b, []
    data_start = align(info_end, align_)
    out = bytearray(b[:24]) + b"".join(b[s:e] for _, s, e, _, _ in kvs[:k]) + b[kv_end:info_end]
    struct.pack_into("<Q", out, 16, k)
    if len(b) > info_end:
        out += bytes(align(len(out), align_) - len(out)) + b[data_start:]
    rep["findings"].append(dict(kind="gguf_bla_metadata", certain=True, keys=[x[0] for x in run], kv_count=[nkv, k],
                                note="exact when the original data region used minimal zero padding (llama.cpp, gguf-py)"))
    return bytes(out), [("gguf_metadata", b"".join(b[s:e] for _, s, e, _, _ in run))]


ST_BLA_META = re.compile(r"enclave\.(delegation\.(status|notice)|manifest\.\d+|canary\.(token|transport)\.\d+|diagnostic\.\d+)|"
                         r"bla\.shield\.signature|bla\.sidecar\.v1")


@_tolerant
def safetensors_strip(b, rep):
    """BLA re-serialises the header with JSON.stringify (compact, space-padded to 8), adds enclave.*/bla.* keys to
    __metadata__ (creating it as the last key if missing) and an enclave_topology_seal object to the first tensor.
    Undo and re-serialise the same way: exact for headers written by the safetensors library (compact, space-padded)."""
    import json
    if len(b) < 16 or b[8:9] != b"{":
        return None
    n = struct.unpack_from("<Q", b, 0)[0]
    if not 2 <= n <= min(len(b) - 8, 100 << 20):
        return None
    try:
        h = json.loads(b[8:8 + n].rstrip(b" ").decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(h, dict):
        return None
    meta = h.get("__metadata__")
    sig = isinstance(meta, dict) and re.fullmatch(r"BLA-MODEL-SHIELD-[0-9a-f]{8}", str(meta.get("bla.shield.signature", "")))
    if not sig:
        return b, []
    removed = {k: meta.pop(k) for k in list(meta) if ST_BLA_META.fullmatch(k)}
    if not meta and list(h)[-1] == "__metadata__":
        del h["__metadata__"]          # BLA created it (as the last key)
    for k, v in h.items():
        if k != "__metadata__" and isinstance(v, dict) and "enclave_topology_seal" in v:
            removed[k + ".enclave_topology_seal"] = v.pop("enclave_topology_seal")
            break
    raw = json.dumps(h, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    raw += b" " * (align(len(raw), 8) - len(raw))
    rep["findings"].append(dict(kind="safetensors_bla_metadata", certain=True, keys=sorted(removed),
                                note="header re-serialised compactly (space-padded to 8): exact for files written by "
                                     "the safetensors library"))
    return struct.pack("<Q", len(raw)) + raw + b[8 + n:], [("safetensors_metadata", json.dumps(removed).encode())]


SQLITE_BLA_OBJECTS = ("v_enclave_active_topology", "bla_sidecar_v1", "enclave_key_hierarchy", "tpm2_attestation_ledger",
                      "zero_trust_session_leases", "canary_transport_redaction", "system_diagnostic_log")


def sqlite_strip(b, rep):
    """BLA adds honey tables, a view and generated columns through SQLite itself (sqlite.ts), so the original bytes
    cannot be restored. The content can: drop BLA's objects in an in-memory copy and VACUUM. Not byte-identical.
    Needs Python 3.11+ (sqlite3 deserialize); no file is written and no SQL from the database is run (triggers and
    generated columns are never evaluated: only DROP and VACUUM)."""
    import sqlite3
    if b[:16] != b"SQLite format 3\x00" or not hasattr(sqlite3.Connection, "deserialize"):
        return None
    if not re.search(rb"CREATE TABLE \"?(enclave_key_hierarchy|tpm2_attestation_ledger|zero_trust_session_leases)", b):
        return b, []
    con = sqlite3.connect(":memory:")
    try:
        for opt in ("SQLITE_DBCONFIG_DEFENSIVE", "SQLITE_DBCONFIG_TRUSTED_SCHEMA"):
            if hasattr(sqlite3, opt) and hasattr(con, "setconfig"):
                con.setconfig(getattr(sqlite3, opt), opt.endswith("DEFENSIVE"))
        con.deserialize(b)
        names = {n: t for n, t in con.execute("SELECT name, type FROM sqlite_master WHERE type IN ('table','view')")}
        dropped = [n for n in SQLITE_BLA_OBJECTS if n in names]
        for n in dropped:
            con.execute(f'DROP {"VIEW" if names[n] == "view" else "TABLE"} "{n}"')
        con.commit()
        con.execute("VACUUM")
        out = con.serialize()
    except sqlite3.Error as e:
        rep["findings"].append(dict(kind="sqlite_honey_schema", certain=False, kept=True, note=f"could not clean: {e}"))
        return b, []
    finally:
        con.close()
    rep["findings"].append(dict(kind="sqlite_honey_schema", certain=True, dropped=dropped,
                                note="content restored (BLA's tables/view dropped, VACUUM); the file is a valid database "
                                     "but not byte-identical to the original"))
    return bytes(out), [("sqlite_objects", ",".join(dropped).encode())]


# BLA_CONTENT kinds that are plain strings, safe to blank in place in native code/data (not DEX/pyc structures, not
# section headers, not decoy code)
BLA_STRING_KINDS = ("native_banner", "other_banner", "canary_labels", "fake_rustc_paths", "decoy_dart_pool",
                    "decoy_go_module", "decoy_pdb", "dotnet_slot_names", "fuse_sentinel_spray", "decoy_rtti", "model_shield")


def neutralise_bla_strings(b, literals=None):
    """Blank BLA's decoy strings that are linked into a program (compile-time headers, .bla_shield, decoy blocks copied
    into native libraries): each whole string up to 512 bytes, else just the matched text. Same length, nothing moves.
    Returns (bytes, removed parts, finding or None).

    `literals`: JS literal/comment bodies from dechaff.source. When given, every span is clipped into
    one of them first. The printable-run expansion above is the same hazard as the one in
    planted_text_spans -- in source it runs straight through quotes, commas and property names
    (2026-12-18)."""
    if b[:3] == b"dex" or b[2:4] == b"\r\n" or b[:4] == b"PK\x03\x04":
        return b, [], None
    out, spans = bytearray(b), []
    for k in BLA_STRING_KINDS:
        rx, need = BLA_CONTENT[k]
        ms = list(BLA_FAST[k].finditer(b))
        if len(ms) < need:
            continue
        for m in ms:
            a, z = m.start(), m.end()
            while a > 0 and 0x20 <= b[a - 1] < 0x7f and m.start() - a < 512:
                a -= 1
            while z < len(b) and 0x20 <= b[z] < 0x7f and z - m.end() < 512:
                z += 1
            if z - a > 512 or (a > 0 and 0x20 <= b[a - 1] < 0x7f) or (z < len(b) and 0x20 <= b[z] < 0x7f):
                a, z = m.start(), m.end()
            spans.append((a, z, k))
    if literals is not None:
        spans = _source.confine(spans, literals)
    if not spans:
        return b, [], None
    spans.sort()
    removed, kinds, last = [], {}, -1
    for a, z, k in spans:
        a = max(a, last)
        if a >= z:
            continue
        out[a:z] = b"#" * (z - a)
        removed.append((f"bla_string@{a:#x}", b[a:z]))
        kinds[k] = kinds.get(k, 0) + 1
        last = z
    return bytes(out), removed, dict(kind="bla_strings_neutralised", certain=True, count=len(removed), kinds=kinds,
                                     note="BLA decoy strings linked into the program blanked in place with '#' (same "
                                          "length); any decoy code that references them is still there")

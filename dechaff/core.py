"""analyse(): run every stripper and the generic flags over one file's bytes and build the report."""
import re

from . import __version__
from ._parse import URLISH, elf_parse, pe_parse, region_map, sha256, strings_of, where
from .bla import BLA_QUICK, apk_strip, bla_content, decoy_file, decoy_islands_left, dex_strip, elf_strip, find_trailer, il2cpp_strip, jvm_strip, \
    gguf_strip, macho_strip, pe_strip, pyc_strip, safetensors_strip, sqlite_strip, \
    neutralise_bla_strings, trailer_end
from . import deadcode, source
from .flags import DECOY_CRED, anomalies, injection_hits, neutralise_text

# what an analyst could mistake for the sample's own IOCs in a removed layer
DECOY_VALUE_RXS = (URLISH, DECOY_CRED,
                   rb"(?<![A-Za-z0-9.-])(?:[a-z0-9-]{1,40}\.)+(?:internal|local|corp|lan|com|net|org|io)(?![A-Za-z0-9-])",
                   rb"[A-Za-z_][A-Za-z0-9_]{2,40}=[\x21-\x7e]{4,120}", rb"\b[a-z]+_canary_[a-z0-9_]{4,60}\b")

MACHO_MAGIC = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
               b"\xbe\xba\xfe\xca")
_SEV = {"high": 0, "medium": 1, "info": 2}
_FORMATS = {b"MZ": "pe", b"\x7fE": "elf", b"de": "dex", b"\xca\xfe": "jvm-class", b"\xaf\x1b": "il2cpp-metadata"}


def embedded_bla(b, depth=0):
    """BLA-protected PE/ELF files embedded in another file with an int32 length in front (.NET manifest resources and
    similar containers). Returns [(offset, length, inner report, inner clean bytes, inner removed parts)]."""
    out = []
    if depth >= 2 or len(b) < 0x400:
        return out
    for magic, parse in ((b"MZ", pe_parse), (b"\x7fELF", elf_parse)):
        i = b.find(magic, 4)
        while i >= 0:
            n = int.from_bytes(b[i - 4:i], "little")
            if 0x400 <= n <= len(b) - i:
                blob = b[i:i + n]
                if parse(blob) and (find_trailer(blob, 0) >= 0 or BLA_QUICK.search(blob)):
                    r, c, rem = analyse(blob, depth=depth + 1)
                    if r["bla_detected"]:
                        out.append((i, n, r, c, rem))
                        i = b.find(magic, i + n)
                        continue
            i = b.find(magic, i + 1)
    return sorted(out, key=lambda x: x[0])


def analyse(b, name="", depth=0, neutralise=False):
    """Returns (report dict, clean bytes, removed parts [(name, bytes)]). clean == b when nothing was removed.
    neutralise=True also overwrites planted LLM-directed strings (any tool, not only BLA) with a same-length marker."""
    rep = dict(tool="dechaff", version=__version__, input=name, input_sha256=sha256(b), input_size=len(b), findings=[])
    members = None
    r = pe_strip(b, rep) or elf_strip(b, rep) or dex_strip(b, rep) or il2cpp_strip(b, rep) or jvm_strip(b, rep) \
        or pyc_strip(b, rep) or macho_strip(b, rep) or gguf_strip(b, rep) or \
        safetensors_strip(b, rep) or sqlite_strip(b, rep)
    if r is None:
        a = apk_strip(b, rep)
        if a is not None:
            clean, removed, members = a
            rep["format"] = "zip/apk"
    if r is None and members is None:
        rep["format"] = "bla decoy file" if decoy_file(b, rep) else "other (flags only)"
        clean, removed = b, []
    elif r is not None:
        rep["format"] = "mach-o" if b[:4] in MACHO_MAGIC else "gguf" if b[:4] == b"GGUF" else \
            "safetensors" if b[8:9] == b"{" else "sqlite" if b[:6] == b"SQLite" else _FORMATS.get(b[:2], "pyc" if b[2:4] == b"\r\n" else "?")
        clean, removed = r
    if members is None:
        # a whole BLA-protected program stored inside this one (e.g. a .NET resource): strip it and put the clean
        # copy back in the same slot, zero-padded, so every offset in the container stays valid
        emb = embedded_bla(clean, depth)
        if emb:
            buf = bytearray(clean)
            removed = list(removed)
            for off, n, r2, c2, rem2 in emb:
                buf[off:off + n] = c2 + bytes(n - len(c2))
                removed += [(f"embedded@{off:#x}:{k}", x) for k, x in rem2]
                rep["findings"].append(dict(
                    kind="embedded_bla_payload", certain=True, offset=off, length=n, clean_length=len(c2),
                    inner_format=r2["format"], inner_sha256=r2["input_sha256"], inner_clean_sha256=sha256(c2),
                    inner_findings=sorted({f["kind"] for f in r2["findings"] if f.get("certain")}),
                    note="stripped in place: the clean program is at [offset, offset+clean_length), the rest of its "
                         "slot is zeroed; the container is not byte-identical to any original"))
            clean = bytes(buf)
            if rep["format"] == "other (flags only)":
                rep["format"] = "other (container)"
        # BLA trailers left inside the file (packed or re-signed after BLA, embedded without a length): zero each one
        # whose end we can prove (it ends with BLA's zlib cargo-auditable block) and that does not reach the next trailer
        t = find_trailer(clean, 0)
        buf = None
        while t >= 0:
            nxt = find_trailer(clean, t + 1)
            e = trailer_end(clean, t, limit=(nxt - t) if nxt > 0 else 16 << 20)
            if e:
                buf = buf or bytearray(clean)
                buf[t:e] = bytes(e - t)
                removed = list(removed) + [(f"trailer@{t:#x}", clean[t:e])]
                rep["findings"].append(dict(kind="bla_trailer_zeroed", certain=True, offset=t, length=e - t,
                                            note="BLA trailer inside the file (packed, re-signed or embedded after BLA): "
                                                 "zeroed in place, offsets unchanged; not byte-identical to any original"))
            t = nxt
        if buf is not None:
            clean = bytes(buf)
    if neutralise and members is None:
        # Source-aware blanking. On a binary a planted string has no syntax around it and same-length
        # blanking is always safe; in source the lures sit inside string literals whose commas, quotes
        # and property names a span would otherwise take with it. Lex the file once and confine every
        # span -- from both neutralisers -- to a literal or comment body. If it will not lex, change
        # nothing and say so: a file we refuse to clean is recoverable, a file we corrupt is not.
        # (2026-12-18, after REA reported parse_failures: 1 on a cleaned BLA artifact.)
        literals, refused = None, False
        # Source mode is entered only when the NAME says JavaScript. Sniffing the content for it was
        # the mistake: an HTML page, a Markdown file and a YAML collection all got classified as
        # JavaScript because each used `function` or `var` a few times, and all three then lost their
        # planted-text blanking entirely. An unnamed buffer takes the flat path it always took --
        # that path is correct for binaries and for every text format that is not source (2026-12-18).
        if source.named_source(name) and source.is_textual(clean):
            try:
                literals = source.literal_spans(clean)
            except source.LexError as e:
                # Named as source, so flat blanking would corrupt it: refuse and say so loudly.
                refused = True
                rep["source_aware"] = "refused"
                rep["findings"].append(dict(
                    kind="source_not_lexed", certain=False, offset=0, length=len(clean),
                    note=f"named as JavaScript-like source but did not lex ({e}); planted text was left in "
                         "place rather than blanked, because it could not be blanked without risking the "
                         "syntax. Read the file as received and treat any planted text as present."))
        if not refused:
            rep["source_aware"] = literals is not None
            clean, rem, found = neutralise_text(clean, literals)
            removed = list(removed) + rem
            rep["findings"] += found
            clean, rem, f = neutralise_bla_strings(clean, literals)
            if f:
                removed = list(removed) + rem
                rep["findings"].append(f)
            # Unreachable bodies behind an always-false guard: BLA's exhaustion shields. Only in
            # source mode, because this needs the lexer to find the function and block boundaries,
            # and only where the predicate is provably false for every input. See deadcode.py.
            if literals is not None:
                clean, rem, found = deadcode.neutralise_dead_guards(clean, literals)
                removed = list(removed) + rem
                rep["findings"] += found
    certain = [f for f in rep["findings"] if f.get("certain")]
    rep["layer"] = "BLA" if certain else None
    rep["bla_detected"] = bool(certain)
    embedded = any(f["kind"] in ("embedded_bla_payload", "llm_text_neutralised", "macho_trailer_zeroed", "sqlite_honey_schema",
                                       "bla_trailer_zeroed", "bla_strings_neutralised") for f in rep["findings"])
    rep["removed_bytes"] = len(b) - len(clean) if members is None and not embedded else sum(len(x) for _, x in removed)
    rep["removed_parts"] = [dict(part=k, bytes=len(x), llm_directed_text=injection_hits(x)) for k, x in removed]
    decoys = sorted({u.decode("latin1") for _, x in removed for u in re.findall(URLISH, x)})
    rep["decoy_urls"] = decoys[:500]
    rep["decoy_urls_total"] = len(decoys)
    if members is None:
        # flags on what the analyst will actually look at: the clean copy, or the input if nothing was removed
        rep["remaining_llm_directed_text"] = injection_hits(clean)
        rep["flags"] = anomalies(clean)
    else:
        # archive: the zip bytes are compressed, so look inside each kept member instead
        rep["remaining_llm_directed_text"], rep["flags"] = {}, []
        for n, data in members:
            if len(data) > 64 * 2**20:
                continue
            for k, v in injection_hits(data).items():
                rep["remaining_llm_directed_text"][k] = rep["remaining_llm_directed_text"].get(k, 0) + v
            for f in anomalies(data):
                if f["kind"] == "overlay" and f["severity"] == "info":
                    continue
                f["where"] = [n + ":" + w for w in f.get("where", ["whole member"])]
                rep["flags"].append(f)
        rep["flags"].sort(key=lambda f: _SEV[f["severity"]])
    # BLA content still in the analysed file (linked in at build time, or a layout we cannot undo exactly)
    left = []
    for n, data in (members if members is not None else [("", clean)]):
        for k, cnt, ws, off in bla_content(data):
            left.append(dict(kind=k, count=cnt, where=[(n + ":" if n else "") + w for w in ws], first_offset=off))
    for x in left:
        for f in rep["findings"]:
            if f.get("kind") == "embedded_bla_payload" and f["offset"] <= x["first_offset"] < f["offset"] + f["length"]:
                x["where"] = [f"embedded@{f['offset']:#x} (inside the embedded program)"] + x["where"]
    for f in rep["findings"]:
        if f.get("kind") == "nested_bla_decoy_members":
            left.append(dict(kind="nested_bla_decoy_members", count=f["count"], where=f["members"][:5], first_offset=0))
        # A .enclave section we recognised but could not prove safe to remove is BLA content still in the
        # file. Without this the verdict could read bla_stripped while a whole decoy section was left in
        # place -- "we removed the layer" when half of it is still there. Reported, so the caller knows.
        # ...but only when the section actually holds BLA's decoy code. A section merely named
        # .enclave with no decoy islands is somebody else's (SGX, a vendor's own naming), and calling
        # that "BLA content" would be a false positive on a file we have no business flagging.
        if f.get("kind") == "pe_enclave_section" and f.get("kept") and f.get("decoy_islands"):
            left.append(dict(kind="pe_enclave_section_kept", count=f["decoy_islands"],
                             where=[f".enclave@{f['rawptr']:#x}"], first_offset=f["rawptr"]))
    # Decoy code left anywhere else. The section walk above only reaches BLA's own trailing .enclave
    # sections; islands in a .enclave that is not last, in a section the certificate table points
    # into, or inside a packed section all survive it -- silently, in files reported bla_stripped,
    # until this scan. Keeping them can be correct; not saying so never is. Ranges already reported
    # as a kept .enclave are skipped so one leftover is not listed twice.
    said = [(f["rawptr"], f["rawptr"] + f.get("rawsize", 0)) for f in rep["findings"]
            if f.get("kind") == "pe_enclave_section" and f.get("kept") and f.get("decoy_islands")]
    for n, data in (members if members is not None else [("", clean)]):
        regs, ov, _ = region_map(data)
        runs = [(o, c) for o, c in decoy_islands_left(data)
                if not any(a <= o < b_ for a, b_ in said)]
        if runs:
            left.append(dict(kind="bla_decoy_code_kept", count=sum(c for _o, c in runs),
                             where=[(n + ":" if n else "") + w
                                    for w in sorted({where(o, regs, ov) for o, _c in runs})],
                             first_offset=runs[0][0]))
    rep["bla_content_remaining"] = left
    if left:
        rep["layer"] = "BLA"
        rep["flags"].insert(0, dict(kind="bla_content_not_removed", severity="high",
                                    detail="BLA decoys/markers inside data we cannot prove safe to remove (compile-time "
                                           "headers, mapped .enclave segment, woven .pyc decoys): every string, credential, "
                                           "URL and class/function name in these regions is planted",
                                    where=sorted({w for x in left for w in x["where"]})))
    sev = {f["severity"] for f in rep["flags"]}
    neut = [f for f in rep["findings"] if f["kind"] == "llm_text_neutralised"]
    rep["llm_text_neutralised"] = len(neut)
    # Blanked unreachable guard bodies are reported on their own. They are not counted as proof the
    # file is BLA (the findings carry certain=False): the shape is BLA's, but an always-false guard
    # is a general obfuscation idea and another tool could emit one. What we assert is only what we
    # verified -- the region could not execute, and it is now blank.
    dead = [f for f in rep["findings"] if f["kind"] == "unreachable_guard_body"]
    rep["dead_guard_bodies"] = len(dead)
    if (neut or dead) and not rep["layer"]:
        rep["layer"] = "anti-AI text"
    whole_decoy = rep["format"] == "bla decoy file"
    if not rep["layer"] and passthrough_carrier(b):
        rep["note"] = (f"{passthrough_carrier(b)}: BLA leaves such files byte-identical and writes its decoys to a "
                       "sibling file (<name>.bunfs-snapshot, <name>.bla-sidecar.v1.json); 'clean' says nothing about them")
    rep["verdict"] = ("bla_decoy_file" if whole_decoy else "bla_stripped" if rep["bla_detected"] else
                      "bla_present_not_stripped" if left else "antiai_text_neutralised" if neut else
                      "antiai_code_neutralised" if dead else
                      # refused to blank, and planted text is still in the file: never call that clean
                      "antiai_text_not_neutralised" if rep.get("source_aware") == "refused"
                      and rep.get("remaining_llm_directed_text") else "clean") + (
        "+suspicious" if sev & {"high", "medium"} else "")
    return rep, clean, removed


def passthrough_carrier(b):
    """Kinds of input BLA 3.7 passes through unchanged (native.ts:1956-2015), or None."""
    pe = pe_parse(b)
    if pe and len(pe["dds"]) > 4 and pe["dds"][4][1]:
        return "Authenticode-signed PE"
    if b[:4] in MACHO_MAGIC[:4] and b"\xfa\xde\x0c\xc0" in b[-(1 << 20):]:
        return "code-signed Mach-O"
    if b.endswith(b"\n---- Bun! ----\n"):
        return "Bun standalone executable"
    if b"d3n0l4nd" in b[-64:]:
        return "Deno compiled executable"
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in b[-65536:]:
        return "PyInstaller executable"
    return None


def decoy_values(removed):
    """Values from the removed layer an analyst might otherwise report as IOCs (URLs, hosts, credentials, key=value)."""
    vals = set()
    for _, x in removed:
        for rx in DECOY_VALUE_RXS:
            vals.update(m.group().decode("latin1") for m in re.finditer(rx, x))
    return sorted(v for v in vals if len(v) <= 200)


def removed_strings(removed):
    """Printable strings of each removed part (includes any text the layer addressed to an AI analyst)."""
    return [(k, strings_of(x)) for k, x in removed]


def summary(rep):
    s = {k: rep[k] for k in ("input", "verdict", "layer", "format", "removed_bytes") if k in rep}
    # Say whether the file was treated as source. On "refused" nothing was blanked, which the verdict
    # also says; on True the spans were confined to string and comment bodies. An analyst deciding how
    # far to trust a cleaned file needs to see which of the three happened.
    if rep.get("source_aware"):
        s["source_aware"] = rep["source_aware"]
    if rep.get("output_sha256"):
        s["output_sha256"] = rep["output_sha256"]
    s["findings"] = [f["kind"] + ("" if f.get("certain") else " (kept)") for f in rep["findings"]]
    s["flags"] = [f"{f['severity']}:{f['kind']}" for f in rep["flags"] if f["severity"] != "info"]
    return s

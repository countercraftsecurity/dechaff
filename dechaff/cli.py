"""dechaff command line. Static only: reads bytes, never executes, loads or imports the files it is given."""
import argparse
import json
import os
import re
import sys

from . import __version__
from ._parse import region_map, sha256, where
from .core import analyse, decoy_values, removed_strings, summary
from .textfilter import MODES, Filter
from .terms import TERMS


def _read(p):
    with open(p, "rb") as f:
        return f.read()


def _write_json(rep, dest):
    if dest == "-":
        json.dump(rep, sys.stdout, indent=1)
        sys.stdout.write("\n")
    else:
        with open(dest, "w") as f:
            json.dump(rep, f, indent=1)


def cmd_scan(a):
    rc = 0
    reports = []
    for p in a.files:
        if os.path.isdir(p):
            continue
        try:
            rep, _, _ = analyse(_read(p), p)
        except OSError as e:
            print(json.dumps({"input": p, "error": str(e)}))
            rc = 2
            continue
        reports.append(rep)
        if a.json != "-":
            print(json.dumps(summary(rep)))
    if a.json:
        _write_json(reports[0] if len(reports) == 1 else reports, a.json)
    return rc


def cmd_strip(a):
    rep, clean, removed = analyse(_read(a.file), a.file, neutralise=a.neutralise_text)
    if os.path.abspath(a.output) == os.path.abspath(a.file):
        print("refusing to overwrite the input file", file=sys.stderr)
        return 2
    with open(a.output, "wb") as f:
        f.write(clean)
    rep.update(output=a.output, output_sha256=sha256(clean), output_size=len(clean))
    emb = [f for f in rep["findings"] if f["kind"] == "embedded_bla_payload"]
    if a.extract_embedded and emb:
        os.makedirs(a.extract_embedded, exist_ok=True)
        for f in emb:
            dest = os.path.join(a.extract_embedded, f"{f['inner_clean_sha256']}.{f['inner_format']}.bin")
            with open(dest, "wb") as g:
                g.write(clean[f["offset"]:f["offset"] + f["clean_length"]])
            f["extracted_to"] = dest
    if a.dump_removed and removed:
        with open(a.output + ".decoys.txt", "w") as f:
            f.write("\n".join(decoy_values(removed)) + "\n")
        with open(a.output + ".removed_strings.txt", "w") as f:
            for k, ss in removed_strings(removed):
                f.write(f"## {k}\n" + "\n".join(ss) + "\n")
    if a.json:
        _write_json(rep, a.json)
    if a.json != "-":
        print(json.dumps(summary(rep)))
    return 0


def cmd_locate(a):
    """Where does each value come from? Useful to check an analyst's IOC list against the removed layer."""
    b = _read(a.file)
    regs, ov, _ = region_map(b)
    o = _read(a.original) if a.original else None
    res = {}
    with open(a.values, encoding="utf-8", errors="replace") as f:
        values = [v.strip() for v in f.read().splitlines()]
    for v in values:
        if len(v) < 4:
            continue
        needles = [v.encode("utf-8", "replace"), v.encode("utf-16-le")]
        offs = [m.start() for n in needles for m in re.finditer(re.escape(n), b)][:50]
        r = dict(in_file=sorted({where(x, regs, ov) for x in offs}))
        if o is not None:
            r["only_in_removed_layer"] = not offs and any(n in o for n in needles)
        res[v] = r
    print(json.dumps(res, indent=1))
    return 0


def cmd_filter(a):
    """Text in, cleaned text out: for strings/FLOSS/decompiler output or tool results on their way to an AI model."""
    if a.list_terms:
        for c, m, rx, note in TERMS:
            if a.mode == "extended" or m == "strict":
                rx = rx if isinstance(rx, bytes) else rx.encode()
                print(f"{m:8} {c:14} {rx.decode('utf-8', 'replace')}" + (f"   # {note}" if note else ""))
        return 0
    f = Filter(a.mode)
    srcs = a.files or ["-"]
    data = b"".join(sys.stdin.buffer.read() if p == "-" else _read(p) for p in srcs)
    out = f.run(data)
    if a.output:
        with open(a.output, "wb") as g:
            g.write(out)
    else:
        sys.stdout.buffer.write(out)
        sys.stdout.buffer.flush()
    s = f.summary()
    if a.log:
        with open(a.log, "w", encoding="utf-8") as g:
            g.write(json.dumps({"summary": s}, ensure_ascii=False) + "\n")
            for r in f.records:
                g.write(json.dumps(r, ensure_ascii=False) + "\n")
    if f.records or not a.quiet:
        hint = "" if a.log else " (no --log given: the originals are not kept)"
        print(f"dechaff filter [{a.mode}]: {s['blanked']} planted text blanked, {s['masked']} terms masked, "
              f"{s['encoded_masked']} encoded runs masked{hint}", file=sys.stderr)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dechaff", description="Detect and strip anti-AI layers (decoys, padding, text "
                                 "written to an AI analyst) from binaries. Static only: nothing is executed.")
    ap.add_argument("--version", action="version", version=f"dechaff {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="report layers and flags; writes nothing unless --json is given")
    s.add_argument("files", nargs="+")
    s.add_argument("--json", metavar="PATH", help="full report as JSON ('-' for stdout)")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("strip", help="remove what can be removed exactly and write the clean copy")
    s.add_argument("file")
    s.add_argument("-o", "--output", required=True, help="clean copy (the input is never modified)")
    s.add_argument("--json", metavar="PATH", help="full report as JSON ('-' for stdout)")
    s.add_argument("--dump-removed", action="store_true",
                   help="also write <output>.decoys.txt (planted values: never report them as IOCs) and "
                        "<output>.removed_strings.txt (strings of the removed parts, incl. any LLM-directed text)")
    s.add_argument("--neutralise-text", action="store_true",
                   help="also overwrite strings that address an AI analyst (fake system tags, 'ignore previous "
                        "instructions', 'stop the analysis', dictated verdicts) with a same-length marker, from any "
                        "tool, not only BLA. Offsets do not change; the original text is in the report/removed parts")
    s.add_argument("--extract-embedded", metavar="DIR",
                   help="also write each embedded program dechaff stripped (e.g. a BLA-protected PE inside a .NET "
                        "resource) to DIR as <clean sha256>.<format>.bin")
    s.set_defaults(fn=cmd_strip)
    s = sub.add_parser("locate", help="for each value in a text file, which region of FILE holds it")
    s.add_argument("file")
    s.add_argument("values", help="text file, one value per line (e.g. the IOCs from a report)")
    s.add_argument("--original", help="the file before stripping: also say whether a value was only in the removed layer")
    s.set_defaults(fn=cmd_locate)
    s = sub.add_parser("filter", help="clean a text stream (strings, FLOSS, decompiler output, tool results) before "
                       "it reaches an AI model: blank planted LLM-directed text, mask trigger terms, check base64/hex runs")
    s.add_argument("files", nargs="*", help="text files (default: stdin)")
    s.add_argument("-o", "--output", help="write the cleaned text here (default: stdout)")
    s.add_argument("--mode", choices=MODES, default="strict",
                   help="strict (default): planted text and terms that almost never occur in legitimate software. "
                        "extended: also broader words (suicide, anthrax, Tiananmen, Xi Jinping ...) and medium kinds "
                        "(AI-addressed text, chat templates): for pipelines that cannot afford a refusal")
    s.add_argument("--log", metavar="PATH", help="JSON lines: a summary, then one record per change with the original "
                   "line, so the analyst can see everything that was filtered (ids match the markers in the output)")
    s.add_argument("--list-terms", action="store_true", help="print the terms active in --mode and exit")
    s.add_argument("-q", "--quiet", action="store_true", help="no stderr summary when nothing was changed")
    s.set_defaults(fn=cmd_filter)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

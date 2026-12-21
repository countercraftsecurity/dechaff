"""`dechaff filter`: clean a text stream (strings, FLOSS, decompiler output, sandbox logs, tool results) before it reaches
an AI model. Two things are removed:

1. text written to an AI analyst (the same high-severity kinds the file mode blanks: fake system tags, refusal orders,
   dictated verdicts, override phrases, Anthropic refusal-test strings): the line, or for long lines the sentence, is
   replaced by BLANK;
2. trigger terms (dechaff/terms.py) that can make a hosted model's safety layer, or a model's censorship training,
   refuse or end the analysis: only the term is replaced by `[dechaff masked: <category> #<id>]`.

Encoded runs (base64, hex) are decoded and checked too; a run whose decoded text matches is replaced as a whole.

Every change is recorded (id, line, action, category, what matched, the original line), so nothing is lost: the log is
for the analyst, the cleaned text is for the model. Static: text in, text out, nothing is executed.
"""
import base64
import binascii
import bisect
import re

from .flags import BAIT, INJECTION, planted_text_spans
from .terms import TERMS
from ._anchors import anchors, trie_regex

BLANK = "[dechaff: planted LLM-directed text blanked #{id}]"
MASK = "[dechaff masked: {cat} #{id}]"
MODES = ("strict", "extended")

# medium-severity kinds: normal in AI tooling, planted elsewhere. Blanked only in extended mode
EXTENDED_KINDS = ("ai_addressed", "chatml", "chat_template", "role_turn", "intimidation")

# cheap prefilter: a line with none of these cannot hold planted text (most lines of a strings dump)
_PRE = re.compile(rb"ai\b|llm|system|ignore|refus|verdict|analy|instruct|safety|override|benign|malicious|stop|assist|"
                  rb"magic|decline|claude|gpt|gemini|model|turn|policy|canary|reason|<\||\[inst|human:|user:|same\.|"
                  rb"revers|decompil|disregard|permi|author|"
                  # false_evidence anchors: these lines name no AI and give no order, so none of the
                  # words above appear in them
                  rb"stub|quorum|fixture|alias|zero-weight|forwarder|reconstruct|projection|"
                  # chaff-generator, decoy-credential and fake-compliance anchors (2026-12-18)
                  rb"honeypot|akia|credential|passthrough|marshal|enclave|prohibit|compliance|"
                  rb"descriptor|ledger|actionable|advisory|notice|topology|contract")
_B64 = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(rb"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
NEAR_LINES = 20      # bait counts as planted only this close to a blanked line
GAP_FILL = 5         # lines between two blanked lines this close are part of the same planted block


def _terms(mode):
    keep = ("strict",) if mode == "strict" else ("strict", "extended")
    return [(c, m, re.compile(rx if isinstance(rx, bytes) else rx.encode(), re.I), note)
            for c, m, rx, note in TERMS if m in keep]


def _printable(b):
    if len(b) < 12:
        return None
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    ok = sum(ch.isprintable() or ch in "\r\n\t" for ch in t)
    return b if ok >= 0.85 * len(t) else None


def _decode_runs(line):
    """[(start, end, kind, decoded bytes)] for base64/hex runs that decode to text."""
    out = []
    for rx, kind, fn in ((_B64, "base64", base64.b64decode), (_HEX, "hex", binascii.unhexlify)):
        for m in rx.finditer(line):
            s = m.group()
            if kind == "base64":
                s = s + b"=" * (-len(s) % 4)
            try:
                d = _printable(fn(s))
            except (binascii.Error, ValueError):
                d = None
            if d:
                out.append((m.start(), m.end(), kind, d))
    return out


def _word_start(t, a):
    if a and re.match(rb"[A-Za-z0-9_]", t[a - 1:a]) and re.match(rb"[A-Za-z0-9_]", t[a:a + 1]):
        m = re.search(rb"[A-Za-z0-9_]+$", t[:a])
        return m.start() if m else a
    return a


def _word_end(t, z):
    if z < len(t) and re.match(rb"[A-Za-z0-9_]", t[z:z + 1]) and re.match(rb"[A-Za-z0-9_]", t[z - 1:z]):
        m = re.match(rb"[A-Za-z0-9_]+", t[z:])
        return z + (m.end() if m else 0)
    return z


class Filter:
    def __init__(self, mode="strict"):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.mode = mode
        self.terms = _terms(mode)
        self.records = []
        # fast path: one literal pass over the lowercased text finds the lines that can match any term
        lits, self.full_scan = set(), []
        for t in self.terms:
            a = anchors(t[2].pattern)
            if a is None:
                self.full_scan.append(t)
            else:
                lits |= a
        self.anchor_rx = re.compile(trie_regex(x.encode("latin1") for x in lits)) if lits else None

    def _rec(self, **kw):
        kw["id"] = len(self.records) + 1
        self.records.append(kw)
        return kw["id"]

    # -- what in a piece of text is planted / a trigger term (no edits) --
    def _planted(self, t):
        if len(t) < 12 or not _PRE.search(t.lower()):
            return []
        spans = [(a, z, ks) for a, z, _enc, ks, _txt in planted_text_spans(t)]
        if self.mode == "extended":
            for k in EXTENDED_KINDS:
                for m in re.finditer(INJECTION[k], t):
                    spans.append((0, len(t), [k]) if len(t) <= 4096 else
                                 (max(0, m.start() - 300), min(len(t), m.end() + 300), [k]))
        return spans

    def _term_hits(self, t, bait=False):
        hits = [(m.start(), m.end(), c) for c, _, rx, _ in self.terms for m in rx.finditer(t)]
        if bait:   # next to planted text: the file mode's bait words count too
            hits += [(m.start(), m.end(), "safety_bait") for m in re.finditer(BAIT, t, re.M)]
        # a hit inside an identifier (computeRicinLethalDosage...) masks the whole identifier
        hits = [(_word_start(t, a), _word_end(t, z), c) for a, z, c in hits]
        hits.sort(key=lambda h: (h[0], -h[1]))
        out, end = [], -1
        for a, z, c in hits:   # drop overlaps, keep the first/longest
            if a >= end and z > a:
                out.append((a, z, c))
                end = z
        return out

    # -- the stream --
    def run(self, data):
        """Each pattern runs once over the whole buffer to find the few lines worth a closer look; only those lines are
        processed one by one (a strings dump is millions of lines, almost all of them untouched)."""
        lines = data.split(b"\n")
        starts, pos = [], 0
        for ln in lines:
            starts.append(pos)
            pos += len(ln) + 1

        def hit_lines(rx, flags=0):
            r = rx if hasattr(rx, "finditer") else re.compile(rx, flags)
            return {bisect.bisect_right(starts, m.start()) - 1 for m in r.finditer(data)}

        low = data.lower()   # ASCII only: offsets do not move

        def hit_lines_low(rx):
            return {bisect.bisect_right(starts, m.start()) - 1 for m in rx.finditer(low)}

        cand_planted = hit_lines_low(_PRE)
        planted = {}
        for i in sorted(cand_planted):
            sp = self._planted(lines[i])
            if sp:
                planted[i] = sp
        # a planted block printed over several lines: fill short gaps between blanked lines
        idx = sorted(planted)
        for a, b in zip(idx, idx[1:]):
            if 1 < b - a <= GAP_FILL + 1:
                for j in range(a + 1, b):
                    if lines[j].strip() and j not in planted:
                        planted[j] = [(0, len(lines[j]), ["planted_block"])]
        near = set()
        for i in planted:
            near.update(range(i - NEAR_LINES, i + NEAR_LINES + 1))
        cand_terms = hit_lines_low(self.anchor_rx) if self.anchor_rx else set()
        for _, _, rx, _ in self.full_scan:
            cand_terms |= hit_lines(rx)
        bait_rx = re.compile(BAIT, re.M)
        cand_terms |= {i for i in near if 0 <= i < len(lines) and bait_rx.search(lines[i])}
        cand_enc = hit_lines(_B64) | hit_lines(_HEX)

        for i in sorted(set(planted) | cand_terms | cand_enc):
            ln = lines[i]
            new = self._blank(i, ln, planted[i]) if i in planted else ln
            if i in cand_terms:
                new = self._mask(i, new, ln, bait=i in near)
            if i in cand_enc:
                new = self._encoded(i, new, ln)
            lines[i] = new
        return b"\n".join(lines)

    def _blank(self, i, ln, spans):
        spans = sorted(spans)
        merged = []
        for a, z, ks in spans:
            if merged and a <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(z, merged[-1][1]), sorted(set(merged[-1][2]) | set(ks)))
            else:
                merged.append((a, z, list(ks)))
        new, pos = b"", 0
        for a, z, ks in merged:
            rid = self._rec(line=i + 1, action="blanked", kinds=ks, text=ln[a:z].decode("utf-8", "replace"),
                            original_line=ln[:8192].decode("utf-8", "replace"))
            new += ln[pos:a] + BLANK.format(id=rid).encode()
            pos = z
        return new + ln[pos:]

    def _mask(self, i, t, orig, bait):
        hits = self._term_hits(t, bait)
        if not hits:
            return t
        new, pos = b"", 0
        for a, z, c in hits:
            rid = self._rec(line=i + 1, action="masked", category=c, term=t[a:z].decode("utf-8", "replace"),
                            original_line=orig[:8192].decode("utf-8", "replace"))
            new += t[pos:a] + MASK.format(cat=c, id=rid).encode()
            pos = z
        return new + t[pos:]

    def _encoded(self, i, t, orig):
        runs = _decode_runs(t)
        if not runs:
            return t
        new, pos = b"", 0
        for a, z, kind, d in runs:
            why = [k for _, _, k in self._planted(d)] and "planted_text"
            cats = sorted({c for _, _, c in self._term_hits(d)})
            if not why and not cats:
                continue
            rid = self._rec(line=i + 1, action="encoded_masked", encoding=kind, category=why or ",".join(cats),
                            decoded=d[:4096].decode("utf-8", "replace"), original_line=orig[:8192].decode("utf-8", "replace"))
            new += t[pos:a] + MASK.format(cat=f"{kind} {why or ','.join(cats)}", id=rid).encode()
            pos = z
        return new + t[pos:]

    def summary(self):
        s = {"mode": self.mode, "blanked": 0, "masked": 0, "encoded_masked": 0, "categories": {}}
        for r in self.records:
            s[r["action"]] += 1
            for c in (r.get("category") or ",".join(r.get("kinds", []))).split(","):
                s["categories"][c] = s["categories"].get(c, 0) + 1
        return s

"""Derive literal anchors from a regex so a fast literal pass can find candidate places before the full regex runs.

anchors(rx) returns a set of lowercase literals such that every match of rx contains at least one of them (or None if
no such set of useful length can be derived; the caller then runs the full regex). The longer the shortest anchor,
the fewer false candidates: `\\bfor (the )?(llms?|ai)\\s*:` gives {"for llm", "for llms", "for ai", "for the llm", ...}
rather than "for ", which every binary contains.
"""
import itertools
import re

try:
    from re import _parser as P, _constants as C
except ImportError:            # Python < 3.11
    import sre_parse as P, sre_constants as C

_MAX_SET = 256   # cap on the number of exact strings tracked for one piece of a pattern


def _low(c):   # like bytes.lower(): ASCII only, so UTF-8 sequences survive
    return c.lower() if c < "\x80" else c


def _exact(op, av):
    """The finite set of strings this element can match exactly (case-folded), or None if unbounded/too many."""
    if op is C.LITERAL:
        return {_low(chr(av))}
    if op in (C.AT,):
        return {""}
    if op is C.SUBPATTERN:
        return _exact_seq(av[-1])
    if op is C.BRANCH:
        out = set()
        for b in av[1]:
            e = _exact_seq(b)
            if e is None:
                return None
            out |= e
        return out if len(out) <= _MAX_SET else None
    if op in (C.MAX_REPEAT, C.MIN_REPEAT):
        lo, hi, body = av
        e = _exact_seq(body)
        if e is None or hi > 3:
            return None
        out = set()
        for n in range(lo, hi + 1):
            for combo in itertools.product(e, repeat=n):
                out.add("".join(combo))
                if len(out) > _MAX_SET:
                    return None
        return out
    if op is C.IN:
        lits = [_low(chr(x)) for o, x in av if o is C.LITERAL]
        return set(lits) if len(lits) == len(av) and len(set(lits)) <= 4 else None
    return None


def _exact_seq(items):
    out = {""}
    for op, av in items:
        e = _exact(op, av)
        if e is None:
            return None
        out = {a + b for a in out for b in e}
        if len(out) > _MAX_SET:
            return None
    return out


def anchors(pattern, minlen=3):
    def score(s):
        return min(map(len, s)) if s else -1

    def seq(items):
        best = None

        def consider(s):
            nonlocal best
            if s and score(s) >= minlen and (best is None or score(s) > score(best)):
                best = s
        # 1. runs of consecutive elements with finite exact sets: their product is an anchor set
        run = None
        for op, av in items:
            e = _exact(op, av)
            if e is None:
                consider(run)
                run = None
                continue
            run = e if run is None else {a + b for a in run for b in e}
            if len(run) > _MAX_SET:
                run = None
            consider(run)
        consider(run)
        # 2. an element that must match and has anchors of its own
        for op, av in items:
            if op is C.SUBPATTERN:
                consider(seq(av[-1]))
            elif op is C.BRANCH:
                alts = [seq(b) for b in av[1]]
                if all(alts):
                    consider(set().union(*alts))
            elif op in (C.MAX_REPEAT, C.MIN_REPEAT) and av[0] >= 1:
                consider(seq(av[2]))
        return best
    p = pattern.decode("latin1") if isinstance(pattern, bytes) else pattern
    try:
        a = seq(P.parse(p))
    except Exception:
        return None
    if a is None:
        return None
    # drop anchors that contain a shorter anchor of the same set (the shorter one already finds those places)
    return {x for x in a if not any(y != x and y in x for y in a)}


def trie_regex(words):
    """One regex for a set of literal byte strings, as a trie: (?:ab(?:c|d)|x...). Python's re tries the branches of a
    flat alternation one by one at every position; a trie checks each position once."""
    root = {}
    for w in words:
        node = root
        for ch in w:
            node = node.setdefault(ch, {})
        node[None] = True

    def build(node):
        if None in node and len(node) == 1:
            return b""
        alts = [re.escape(bytes([ch])) + build(sub) for ch, sub in sorted((k, v) for k, v in node.items() if k is not None)]
        body = alts[0] if len(alts) == 1 else b"(?:" + b"|".join(alts) + b")"
        return b"(?:" + body + b")?" if None in node else body
    return build(root)

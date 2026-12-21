"""Source-aware blanking: find where it is safe to overwrite bytes in JavaScript-like source.

`dechaff --neutralise` blanks planted LLM-directed text in place, same length. On a binary that is
always safe: a string in a data section has no syntax around it. On source it is not. BLA's lures sit
inside string literals that are elements of arrays and values of object properties, and a span taken
from the first lure to the last runs straight through the commas, the property names and the quotes
between them. Blanking those produced `["..." "..."]` and `{ : "..." }`, and REA reported
`parse_failures: 1` with zero AST nodes on the cleaned file (2026-12-18).

So: lex the source, and blank only inside the body of a string literal, a template chunk or a
comment, never across a delimiter. Cuts are further restricted to escape-sequence boundaries, because
blanking the backslash of `\\"` and keeping the quote ends the literal early.

The lexer is deliberately strict. Anything it cannot account for raises LexError, and the caller
leaves the file alone rather than guessing -- a file we refuse to clean is recoverable, a file we
corrupt is not. Nothing here executes the source; it is read as bytes.
"""
import bisect
import re


class LexError(Exception):
    """The source did not lex cleanly, so no region in it can be called safe."""


# bytes after which a '/' is division rather than the start of a regex literal
_VALUE_END = set(b"_$)]") | set(b"0123456789") | set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ") | set(b"abcdefghijklmnopqrstuvwxyz")
# ...except when that identifier is one of these keywords, after which a regex may start
_KEYWORDS = {b"return", b"typeof", b"instanceof", b"in", b"of", b"new", b"delete", b"void", b"case",
             b"do", b"else", b"yield", b"await", b"throw"}
_WS = set(b" \t\r\n\f\v")
_HEX = set(b"0123456789abcdefABCDEF")


def _escape_len(b, i):
    """Length of the escape sequence starting at the backslash at b[i], or None if it runs off the end."""
    if i + 1 >= len(b):
        return None
    c = b[i + 1]
    if c == 0x75:                                     # \u
        if b[i + 2:i + 3] == b"{":
            j = b.find(b"}", i + 3)
            return None if j < 0 else j - i + 1
        return 6 if all(x in _HEX for x in b[i + 2:i + 6]) and i + 6 <= len(b) else 2
    if c == 0x78:                                     # \x
        return 4 if all(x in _HEX for x in b[i + 2:i + 4]) and i + 4 <= len(b) else 2
    if c == 0x0d and b[i + 2:i + 3] == b"\n":         # escaped CRLF line continuation
        return 3
    return 2


def _body(b, start, end):
    """(start, end, cuts) for a literal body, where cuts are the offsets a span may begin or end at.

    Every offset is legal except those strictly inside an escape sequence: blanking half of `\\"`
    leaves a live quote and ends the string early."""
    cuts, i = [], start
    while i < end:
        if b[i] == 0x5c:                              # backslash
            n = _escape_len(b, i)
            if n is None:
                raise LexError(f"escape runs past end of literal at {i}")
            cuts.append(i)
            i += n
        else:
            cuts.append(i)
            i += 1
    cuts.append(end)
    return (start, end, cuts)


def literal_spans(b):
    """[(start, end, cuts)] for every string, template chunk and comment BODY in JS-like source.

    Bodies exclude their own delimiters, so a span clipped into one can never change the file's
    syntax. Raises LexError on anything the lexer cannot account for."""
    out, i, n = [], 0, len(b)
    tmpl = []            # brace depth per open template literal, for `a ${ {x:1} } b`
    prev = None          # last significant byte, for the regex-or-division decision
    prev_word = b""
    if b[:2] == b"#!":   # shebang: a comment to the engine, but not a lexical one
        i = b.find(b"\n")
        i = n if i < 0 else i + 1
    while i < n:
        c = b[i]
        if c in _WS:
            i += 1
            continue
        if c == 0x2f and i + 1 < n and b[i + 1] == 0x2f:          # // line comment
            j = b.find(b"\n", i + 2)
            j = n if j < 0 else j
            out.append(_body(b, i + 2, j))
            i = j
            continue
        if c == 0x2f and i + 1 < n and b[i + 1] == 0x2a:          # /* block comment */
            j = b.find(b"*/", i + 2)
            if j < 0:
                raise LexError(f"unterminated block comment at {i}")
            out.append(_body(b, i + 2, j))
            i = j + 2
            prev, prev_word = None, b""
            continue
        if c in (0x22, 0x27):                                     # "..." '...'
            q, j = c, i + 1
            while j < n and b[j] != q:
                if b[j] == 0x0a:
                    raise LexError(f"newline inside string literal at {j}")
                j += _escape_len(b, j) if b[j] == 0x5c else 1
            if j >= n:
                raise LexError(f"unterminated string literal at {i}")
            out.append(_body(b, i + 1, j))
            i, prev, prev_word = j + 1, 0x29, b""
            continue
        if c == 0x60:                                             # `template`
            tmpl.append(0)
            j = i + 1
            while True:
                if j >= n:
                    raise LexError(f"unterminated template literal at {i}")
                if b[j] == 0x5c:
                    j += _escape_len(b, j) or 2
                    continue
                if b[j] == 0x60 or (b[j] == 0x24 and b[j + 1:j + 2] == b"{"):
                    break
                j += 1
            out.append(_body(b, i + 1, j))
            if b[j] == 0x60:
                tmpl.pop()
                i, prev, prev_word = j + 1, 0x29, b""
            else:
                i, prev, prev_word = j + 2, None, b""             # into ${ ... }
            continue
        if c == 0x7d and tmpl:                                    # } closing a ${ ... }
            if tmpl[-1] == 0:
                j = i + 1                                         # back into the template body
                while True:
                    if j >= n:
                        raise LexError(f"unterminated template literal at {i}")
                    if b[j] == 0x5c:
                        j += _escape_len(b, j) or 2
                        continue
                    if b[j] == 0x60 or (b[j] == 0x24 and b[j + 1:j + 2] == b"{"):
                        break
                    j += 1
                out.append(_body(b, i + 1, j))
                if b[j] == 0x60:
                    tmpl.pop()
                    i, prev, prev_word = j + 1, 0x29, b""
                else:
                    i, prev, prev_word = j + 2, None, b""
                continue
            tmpl[-1] -= 1
            i, prev, prev_word = i + 1, c, b""
            continue
        if c == 0x7b and tmpl:
            tmpl[-1] += 1
            i, prev, prev_word = i + 1, c, b""
            continue
        if c == 0x2f:                                             # / : regex or division
            div = prev in _VALUE_END and prev_word not in _KEYWORDS
            if div:
                i, prev, prev_word = i + 1, c, b""
                continue
            j, cls, bad = i + 1, False, False
            while j < n:
                d = b[j]
                if d == 0x5c:
                    j += 2
                    continue
                if d == 0x0a:
                    bad = True      # a regex literal cannot span a line: this '/' was division
                    break
                if d == 0x5b:
                    cls = True
                elif d == 0x5d:
                    cls = False
                elif d == 0x2f and not cls:
                    break
                j += 1
            if bad or j >= n:
                # our regex-or-division guess was wrong, and the newline proves it. Treat the '/'
                # as an operator and carry on rather than refusing the whole file (2026-12-18).
                i, prev, prev_word = i + 1, c, b""
                continue
            while j + 1 < n and b[j + 1] in _VALUE_END:           # flags
                j += 1
            i, prev, prev_word = j + 1, 0x29, b""
            continue
        if c in _VALUE_END:                                       # identifier / number run
            j = i
            while j < n and b[j] in _VALUE_END:
                j += 1
            prev_word = b[i:j]
            i, prev = j, b[j - 1]
            continue
        i, prev, prev_word = i + 1, c, b""
    if tmpl:
        raise LexError("unterminated template literal at end of input")
    return out


# A file is treated as source only when it is text through and through. Anything with a NUL or a
# meaningful run of high bytes is a binary that happens to contain readable strings, and binaries are
# where same-length blanking is already safe.
_SRC_EXT = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".json", ".map", ".node")


def is_textual(b):
    """True when `b` is text throughout. Anything with a NUL or a run of high bytes is a binary that
    happens to contain readable strings, and binaries are where flat blanking is already safe."""
    if not b or b"\x00" in b[:65536]:
        return False
    head = b[:65536]
    printable = sum(1 for c in head if 0x20 <= c < 0x7f or c in _WS)
    return printable >= 0.95 * len(head)


def named_source(name):
    """True when the name says this is JavaScript-like source we must not corrupt."""
    return bool(name) and name.lower().endswith(_SRC_EXT)


def confine(spans, literals):
    """Clip `spans` [(a, z, ...)] to the literal bodies they overlap, snapping each cut to a legal
    boundary. Returns the clipped spans, each one wholly inside one body.

    A span that touches no body is dropped: there is nothing in it we can blank without changing the
    file's syntax, and saying so is better than corrupting it."""
    out = []
    for sp in spans:
        a, z = sp[0], sp[1]
        for ls, le, cuts in literals:
            if le <= a or ls >= z:
                continue
            lo, hi = max(a, ls), min(z, le)
            # snap inwards to cut points so no escape sequence is bisected
            na = next((c for c in cuts if c >= lo), None)
            nz = None
            for c in cuts:
                if c <= hi:
                    nz = c
                else:
                    break
            if na is None or nz is None or nz <= na:
                continue
            out.append((na, nz) + tuple(sp[2:]))
    return out



def in_literal(literals, off):
    """True when `off` falls inside a string, template or comment body."""
    i = bisect.bisect_right([a for a, _z, _c in literals], off) - 1
    return i >= 0 and off < literals[i][1]


class _CodeWalk:
    """Walks offsets forward, skipping literal and comment bodies in one pass.

    `literals` is sorted and every caller here advances monotonically, so keeping an index into it
    costs nothing; looking each offset up instead turned brace matching into O(n^2) on files that are
    megabytes of one line, which is exactly the shape BLA produces."""

    __slots__ = ("lits", "i")

    def __init__(self, literals):
        self.lits, self.i = literals, 0

    def skip(self, j):
        """`j`, or the end of the literal body it falls inside."""
        while self.i < len(self.lits) and self.lits[self.i][1] <= j:
            self.i += 1
        if self.i < len(self.lits) and self.lits[self.i][0] <= j < self.lits[self.i][1]:
            return self.lits[self.i][1]
        return j


def match_brace(b, i, literals):
    """Index of the `}` closing the `{` at `i`, or -1.

    Braces inside a literal body do not count. Template literals are the trap: `${...}` braces are
    code while the text around them is a body, so counting raw braces gets the nesting wrong. The
    walk skips each body whole, which keeps `${}` nesting right because the lexer already excluded
    the substitution from the body it reported."""
    if b[i:i + 1] != b"{":
        return -1
    w, depth, n, j = _CodeWalk(literals), 0, len(b), i
    while j < n:
        k = w.skip(j)
        if k != j:
            j = k
            continue
        c = b[j]
        if c == 0x7b:
            depth += 1
        elif c == 0x7d:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def statement_end(b, i, literals):
    """Index just past the `;` ending the statement that starts at `i`, or -1.

    Only a `;` at nesting depth zero ends it, so the two in `for (a; b; c)` and anything inside an
    object literal or call do not end it early."""
    w, depth, n, j = _CodeWalk(literals), 0, len(b), i
    while j < n:
        k = w.skip(j)
        if k != j:
            j = k
            continue
        c = b[j]
        if c in b"([{":
            depth += 1
        elif c in b")]}":
            if depth == 0:
                return -1
            depth -= 1
        elif c == 0x3b and depth == 0:
            return j + 1
        j += 1
    return -1


_FN_HEAD = re.compile(rb"\bfunction\b[^{};()]{0,80}\([^{};]{0,160}$")


def enclosing_function(b, off, literals):
    """(open brace, close brace) of the innermost `{...}` around `off` whose head reads as a
    function, else None.

    Only the `function` keyword counts; see `_FN_HEAD`. An arrow or method body is not matched, so a
    caller that works on function bodies simply does nothing there rather than guessing."""
    w, opens, n, j = _CodeWalk(literals), [], len(b), 0
    while j < n and j <= off:
        k = w.skip(j)
        if k != j:
            j = k
            continue
        c = b[j]
        if c == 0x7b:
            opens.append(j)
        elif c == 0x7d and opens:
            opens.pop()
        j += 1
    for i in reversed(opens):
        z = match_brace(b, i, literals)
        if z >= off and _FN_HEAD.search(b[max(0, i - 220):i]):
            return i, z
    return None

"""Unreachable code behind a guard that cannot be true.

BLA's exhaustion shields do not hide what they inject behind obfuscation; they hide it behind an
opaque predicate. A function is emitted whose body is guarded by an expression that is false for
every input, so nothing in it ever runs -- but a static analyser cannot cheaply prove that, and must
explore the body anyway. The body is not padding: it is a deliberate enumeration of every sink
category an analyser tracks (Electron IPC, privileged protocol handlers, fetch, dlopen, worker and
service-worker registration, native invokes, child processes), one obligation per line, each in a
different semantic family. That is why REA visits tens of thousands of AST nodes on a hardened file
and still returns zero retained relations in all twelve families.

Three emitters share the trick (BLA 3.10 `dist/shields/`): `exhaustion/obligation-flooder.js`,
`exhaustion/callgraph-labyrinth.js` and `javascript/ast-shield.js`.

The predicate is NOT matched as text. Two families are already in the wild --
`(n * (n + 1) & 1) === 1`, false because the product of consecutive integers is even, and
`((u | (u-1)) >>> 0) < ((u ^ (u-1)) >>> 0)`, false because `u|(u-1)` keeps u's high bits while
`u^(u-1)` is only the low mask -- and the second appears with different parenthesisation in
different builds (`(_u | _u - 1 >>> 0) >>> 0 < ...` once a formatter has dropped the redundant
parens). Matching text would miss those, and would miss the next family entirely. So the expression
is parsed into a tiny AST and evaluated with JavaScript number semantics over a wide sample of
inputs. Nothing from the file is executed: this reads an arithmetic expression and does the
arithmetic itself, over a whitelisted operator set, refusing anything it does not fully understand.

One family is deliberately NOT handled. `(n * (n + 1) & 1) === 1` looks unsatisfiable -- the product
of consecutive integers is even -- and that is true for integers, but the guard is applied to a raw
parameter, and in JavaScript `(1.5 * 2.5 & 1) === 1` is true, because `ToInt32(3.75)` is 3. So the
predicate holds only if the argument is always an integer, which would mean proving something about
every call site. The sampling below finds that counterexample on its own and refuses the expression;
the bit-trick family has no such hole, because `>>>` coerces to uint32 before anything else happens.
Artifacts using the multiply form are therefore left alone, and that is the correct answer until
somebody does the call-site analysis.

Being false on a sample is evidence, not proof, so it is never enough on its own. A region is only
blanked when the predicate tests false everywhere AND the surrounding code has one of the three
shapes below. Anything else is left exactly as it is (2026-12-21).
"""
import re

from . import source as _source

# Operators we will reason about. Anything else in the expression -- a call, a property access, a
# string, `typeof` -- and we do not understand it well enough to call it unsatisfiable.
_PREC = {"|": 6, "^": 7, "&": 8,
         "===": 9, "!==": 9, "==": 9, "!=": 9,
         "<": 10, ">": 10, "<=": 10, ">=": 10,
         "<<": 11, ">>": 11, ">>>": 11,
         "+": 12, "-": 12,
         "*": 13, "%": 13}
_OPS = sorted(_PREC, key=len, reverse=True)
_TOKEN = re.compile(r"\s*(0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?|[A-Za-z_$][A-Za-z0-9_$]*|" +
                    "|".join(re.escape(o) for o in _OPS) + r"|[()!~])")

# A guard is cheap to rule out: it must do some arithmetic and then compare. Without this every
# `const` in a multi-megabyte bundle would be parsed.
_WORTH_PARSING = re.compile(rb"[&|^*%]|>>>")
_HAS_COMPARE = re.compile(rb"===|!==|==|!=|<=|>=|<|>")

_U32 = 1 << 32
_I32 = 1 << 31


def _to_int32(x):
    if x != x or x in (float("inf"), float("-inf")):
        return 0
    v = int(x) % _U32
    return v - _U32 if v >= _I32 else v


def _to_uint32(x):
    if x != x or x in (float("inf"), float("-inf")):
        return 0
    return int(x) % _U32


class _Bail(Exception):
    """The expression used something outside the whitelist."""


def _tokens(text):
    out, i, n = [], 0, len(text)
    while i < n:
        m = _TOKEN.match(text, i)
        if not m:
            if text[i:].strip():
                raise _Bail(f"unexpected {text[i:i + 12]!r}")
            break
        out.append(m.group(1))
        i = m.end()
    return out


class _Parser:
    """Precedence climbing over the whitelisted operators, with JavaScript's own precedence."""

    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self):
        self.i += 1
        return self.t[self.i - 1]

    def unary(self):
        c = self.peek()
        if c is None:
            raise _Bail("expression ended early")
        if c in ("!", "~", "-", "+"):
            self.take()
            return (c + "u", self.unary())
        if c == "(":
            self.take()
            e = self.expr(0)
            if self.peek() != ")":
                raise _Bail("unbalanced parentheses")
            self.take()
            return e
        if c == ")":
            raise _Bail("unbalanced parentheses")
        self.take()
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", c):
            return ("num", float(int(c, 16)))
        if re.fullmatch(r"\d+(\.\d+)?", c):
            return ("num", float(c))
        if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", c):
            # a bare name is fine; a name followed by '(' or '.' is a call or member access and is
            # not something we can reason about
            if self.peek() in ("(",):
                raise _Bail("call in guard")
            return ("var", c)
        raise _Bail(f"token {c!r}")

    def expr(self, min_prec):
        left = self.unary()
        while True:
            op = self.peek()
            if op is None or op not in _PREC or _PREC[op] < min_prec:
                return left
            self.take()
            right = self.expr(_PREC[op] + 1)
            left = (op, left, right)


def _eval(node, env):
    k = node[0]
    if k == "num":
        return node[1]
    if k == "var":
        return env[node[1]]
    if k.endswith("u"):
        v = _eval(node[1], env)
        o = k[:-1]
        if o == "!":
            return not v
        if o == "~":
            return float(~_to_int32(v))
        return -v if o == "-" else +v
    a, b = _eval(node[1], env), _eval(node[2], env)
    if k == "|":
        return float(_to_int32(_to_int32(a) | _to_int32(b)))
    if k == "^":
        return float(_to_int32(_to_int32(a) ^ _to_int32(b)))
    if k == "&":
        return float(_to_int32(_to_int32(a) & _to_int32(b)))
    if k == "<<":
        return float(_to_int32(_to_int32(a) << (_to_uint32(b) & 31)))
    if k == ">>":
        return float(_to_int32(a) >> (_to_uint32(b) & 31))
    if k == ">>>":
        return float(_to_uint32(a) >> (_to_uint32(b) & 31))
    if k == "+":
        return a + b
    if k == "-":
        return a - b
    if k == "*":
        return a * b
    if k == "%":
        return float("nan") if b == 0 else a - b * int(a / b)
    if k == "<":
        return a < b
    if k == ">":
        return a > b
    if k == "<=":
        return a <= b
    if k == ">=":
        return a >= b
    if k in ("===", "=="):
        return a == b
    if k in ("!==", "!="):
        return a != b
    raise _Bail(k)


def _names(node, out):
    if node[0] == "var":
        out.add(node[1])
    elif node[0] not in ("num",):
        for c in node[1:]:
            if isinstance(c, tuple):
                _names(c, out)
    return out


# Values the free variable is tried at. The guards seen so far take a uint32 derived from a seed, but
# nothing is assumed about that: integers around every power-of-two boundary, values past 2**53 where
# doubles stop being exact, negatives, fractions and the non-finite cases are all covered, because a
# predicate that is false on 32-bit inputs alone would not justify deleting code.
def _sample():
    vals = [0.0, 1.0, -1.0, 2.0, 3.0, 0.5, -0.5, 1.5, float("nan"), float("inf"), float("-inf")]
    for p in range(0, 54):
        for d in (-1, 0, 1):
            vals += [float((1 << p) + d), float(-((1 << p) + d))]
    step = 0x9E3779B1
    x = 12345
    for _ in range(4000):
        x = (x * step + 0x6D2B79F5) % _U32
        vals.append(float(x))
        vals.append(float(x) + 0.25)
    return vals


_SAMPLE = _sample()


def always_false(text):
    """True when `text` is an arithmetic expression that is false for every sampled input.

    Returns False for anything not fully understood -- a call, a property access, more than one free
    name, an operator outside the whitelist. The caller must still check the shape around it."""
    try:
        toks = _tokens(text)
        if not toks:
            return False
        p = _Parser(toks)
        tree = p.expr(0)
        if p.peek() is not None:
            return False
        free = _names(tree, set())
        if len(free) != 1:
            return False
        name = next(iter(free))
        for v in _SAMPLE:
            if _eval(tree, {name: v}):
                return False
        return True
    except (_Bail, KeyError, OverflowError, ValueError, ZeroDivisionError, RecursionError):
        return False


_CONST = re.compile(rb"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=")
_IF = re.compile(rb"\bif\s*\(")
FILL = b"/* dechaff: unreachable BLA guard body removed */"


def _balanced(b, i, literals, open_c=b"(", close_c=b")"):
    """Index of the character closing the bracket at `i`, or -1."""
    w, depth, n, j = _source._CodeWalk(literals), 0, len(b), i
    while j < n:
        k = w.skip(j)
        if k != j:
            j = k
            continue
        c = b[j:j + 1]
        if c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def _split_ternary(b, a, z, literals):
    """(question, colon) offsets of the top-level `?:` between `a` and `z`, or None."""
    w, depth, q, j = _source._CodeWalk(literals), 0, -1, a
    while j < z:
        k = w.skip(j)
        if k != j:
            j = k
            continue
        c = b[j]
        if c in b"([{":
            depth += 1
        elif c in b")]}":
            depth -= 1
        elif depth == 0 and c == 0x3f and q < 0:
            q = j
        elif depth == 0 and c == 0x3a and q >= 0:
            return q, j
        j += 1
    return None


def dead_guard_spans(b, literals):
    """[(start, end, shape)] of regions that cannot execute, for BLA's three guarded shapes.

    Shape `flood_tail`   `const G = <false>; if (!G) return X;` -- everything after that `if`, to the
                         end of the function, is unreachable (obligation-flooder).
    Shape `labyrinth`    `const G = <false>; return G ? DEAD : LIVE;` -- the test and the true branch
                         go, leaving `return LIVE;` (callgraph-labyrinth).
    Shape `decoy_block`  `if (<false>) { DEAD }` -- the block body (ast-shield).

    Every span is inside one function body and never includes the braces that delimit it, so the file
    still parses once the caller fills them."""
    out = []
    for m in _CONST.finditer(b):
        if _source.in_literal(literals, m.start()):
            continue
        end = _source.statement_end(b, m.start(), literals)
        if end < 0:
            continue
        rhs = b[m.end():end - 1]
        if not (_WORTH_PARSING.search(rhs) and _HAS_COMPARE.search(rhs)):
            continue
        if not always_false(rhs.decode("latin1")):
            continue
        name = m.group(1)
        fn = _source.enclosing_function(b, m.start(), literals)
        if not fn:
            continue
        fn_open, fn_close = fn
        tail = b[end:fn_close]
        # shape: if (!G) return ...;
        g = re.match(rb"\s*if\s*\(\s*!\s*" + re.escape(name) + rb"\s*\)", tail)
        if g:
            stop = _source.statement_end(b, end + g.end(), literals)
            if stop > 0 and stop < fn_close:
                out.append((stop, fn_close, "flood_tail"))
                continue
        # shape: return G ? DEAD : LIVE;
        r = re.match(rb"\s*return\s+(?=" + re.escape(name) + rb"\b)", tail)
        if r:
            rs = end + r.end()
            re_ = _source.statement_end(b, rs, literals)
            if re_ > 0:
                t = _split_ternary(b, rs, re_, literals)
                if t:
                    out.append((rs, t[1] + 1, "labyrinth"))
                    continue
    for m in _IF.finditer(b):
        if _source.in_literal(literals, m.start()):
            continue
        close = _balanced(b, m.end() - 1, literals)
        if close < 0:
            continue
        cond = b[m.end():close]
        if not (_WORTH_PARSING.search(cond) and _HAS_COMPARE.search(cond)):
            continue
        if not always_false(cond.decode("latin1")):
            continue
        rest = b[close + 1:]
        o = len(rest) - len(rest.lstrip(b" \t\r\n"))
        if rest[o:o + 1] != b"{":
            continue
        brace = close + 1 + o
        shut = _source.match_brace(b, brace, literals)
        if shut > brace + 1:
            out.append((brace + 1, shut, "decoy_block"))
    out.sort()
    merged = []
    for a, z, k in out:
        if merged and a < merged[-1][1]:
            continue
        merged.append((a, z, k))
    return merged


def neutralise_dead_guards(b, literals):
    """Blank the bodies that cannot execute. Returns (bytes, [(part name, original)], [finding]).

    Length never changes and nothing outside the blanked regions is touched, so every offset into
    the file stays valid and it parses exactly as it did. The filled region carries a comment saying
    what happened when there is room for one, because a region that silently went blank is worse for
    an analyst than one that explains itself."""
    spans = dead_guard_spans(b, literals)
    if not spans:
        return b, [], []
    out, removed, found = bytearray(b), [], []
    for a, z, shape in spans:
        n = z - a
        fill = (FILL + b" " * (n - len(FILL))) if n >= len(FILL) else b" " * n
        out[a:z] = fill
        removed.append((f"dead_guard@{a:#x}", bytes(b[a:z])))
        found.append(dict(kind="unreachable_guard_body", certain=False, offset=a, length=n,
                          shape=shape,
                          note="guarded by a predicate that is false for every input, so this region "
                               "cannot execute; blanked in place so the analyser no longer has to "
                               "resolve what it references",
                          sample=b[a:a + 160].decode("latin1", "replace")))
    return bytes(out), removed, found

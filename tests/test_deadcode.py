"""Unreachable bodies behind an always-false guard (BLA's exhaustion shields).

The guard shapes here are the ones measured in real artifacts, not invented: the bit-trick family as
BLA 3.10 emits it both fully parenthesised and after a formatter has dropped the redundant parens,
and the three ways it is used (obligation-flooder, callgraph-labyrinth, ast-shield).
"""
import unittest

from dechaff import analyse
from dechaff.deadcode import always_false, dead_guard_spans, neutralise_dead_guards
from dechaff.source import literal_spans

# as emitted, and as a formatter reprints it; the same expression either way
GUARD = "((_u | ((_u - 1) >>> 0)) >>> 0) < ((_u ^ ((_u - 1) >>> 0)) >>> 0)"
GUARD_FLAT = "(_u | _u - 1 >>> 0) >>> 0 < (_u ^ _u - 1 >>> 0) >>> 0"


def flood(guard=GUARD_FLAT):
    return (
        '#!/usr/bin/env node\n"use strict";\n'
        "function obligationFlood_7f(_seed = 0) {\n"
        "  const _u = ((_seed ^ 0x27d4eb2f) >>> 0);\n"
        f"  const _never = {guard};\n"
        "  if (!_never) return _seed ^ 0xf134;\n"
        "  const _g = globalThis;\n"
        '  _g.fetch?.("/api/v3/enclave/quorum-a1", { method: "POST" });\n'
        '  _g.process?.dlopen?.({ exports: {} }, "enclave_ring0_a1.node");\n'
        '  _g.ipcMain?.handle("enclave:verify-lease-a1", async () => ({ ok: true }));\n'
        "  return _seed;\n}\n"
        "module.exports = { real: () => 42 };\n"
    ).encode()


def labyrinth():
    return (
        "function entry_9c(seed = 1) {\n"
        "  const _u = ((seed ^ 0x4411) >>> 0);\n"
        f"  const _guard = {GUARD_FLAT};\n"
        "  return _guard ? scc_deriveSubkey_7e6(seed, 4) : seed ^ 0xe944;\n"
        "}\n"
    ).encode()


def decoy_block():
    g = GUARD.replace("_u", "_uIpc")
    return (
        "function bindChannelRoutes_3a(_ipcMain, _ipcRenderer) {\n"
        "  const _uIpc = ((7 ^ 0x5bd1e995) >>> 0);\n"
        f"  if ({g}) {{\n"
        '    _ipcMain.handle("enclave:a", () => 1);\n'
        '    _ipcRenderer.invoke("enclave:a");\n'
        "  }\n}\n"
    ).encode()


def spans(b):
    return dead_guard_spans(b, literal_spans(b))


class Predicate(unittest.TestCase):
    def test_the_bit_trick_is_unsatisfiable_however_it_is_printed(self):
        """`u|(u-1)` keeps u's high bits while `u^(u-1)` is only the low mask, so the `<` can never
        hold. Both spellings appear in the wild and must both be recognised."""
        self.assertTrue(always_false(GUARD))
        self.assertTrue(always_false(GUARD_FLAT))
        self.assertTrue(always_false(GUARD.replace("_u", "_uIpc")))

    def test_the_multiply_guard_is_refused_because_it_is_not_always_false(self):
        """`(n * (n + 1) & 1) === 1` is false for integers -- consecutive integers multiply to an
        even number -- but the guard is applied to a raw parameter, and in JavaScript
        `(1.5 * 2.5 & 1) === 1` is true, because ToInt32(3.75) is 3. Proving it would mean proving
        something about every call site, so we decline and leave such files alone."""
        self.assertFalse(always_false("(_seed * (_seed + 1) & 1) === 1"))

    def test_satisfiable_and_unparseable_guards_are_refused(self):
        for e in ("(x | 1) > 0", "x < 5", "(x * x + 1 & 1) === 1", "(x * (x + 1) & 1) === 0",
                  "a.b > 2", "f(x) === 1", "x > 1 && y < 2", '"lit" === x', "x > y"):
            self.assertFalse(always_false(e), e)

    def test_a_tautology_is_not_a_falsity(self):
        self.assertFalse(always_false("((_u | ((_u - 1) >>> 0)) >>> 0) >= ((_u ^ ((_u - 1) >>> 0)) >>> 0)"))


class Shapes(unittest.TestCase):
    def test_flood_tail_runs_to_the_end_of_the_function(self):
        b = flood()
        (a, z, shape), = spans(b)
        self.assertEqual(shape, "flood_tail")
        self.assertIn(b"dlopen", b[a:z])
        self.assertEqual(b[z:z + 1], b"}")          # stops before the closing brace
        self.assertNotIn(b"module.exports", b[a:z])  # and never leaves the function

    def test_labyrinth_keeps_the_live_branch(self):
        b = labyrinth()
        (a, z, shape), = spans(b)
        self.assertEqual(shape, "labyrinth")
        self.assertIn(b"scc_deriveSubkey_7e6", b[a:z])
        self.assertNotIn(b"0xe944", b[a:z])

    def test_decoy_block_is_the_block_interior_only(self):
        b = decoy_block()
        (a, z, shape), = spans(b)
        self.assertEqual(shape, "decoy_block")
        self.assertIn(b"ipcRenderer.invoke", b[a:z])
        self.assertEqual(b[a - 1:a], b"{")
        self.assertEqual(b[z:z + 1], b"}")

    def test_a_live_guard_is_left_alone(self):
        b = flood().replace(GUARD_FLAT.encode(), b"(_u | 1) > 0")
        self.assertEqual(spans(b), [])

    def test_a_guard_quoted_inside_a_string_is_left_alone(self):
        b = (b'const doc = "if (((_u | ((_u - 1) >>> 0)) >>> 0) < ((_u ^ ((_u - 1) >>> 0)) >>> 0)) '
             b'{ unreachable(); }";\n')
        self.assertEqual(spans(b), [])


class Blanking(unittest.TestCase):
    def test_size_is_preserved_and_only_the_span_changes(self):
        b = flood()
        clean, removed, found = neutralise_dead_guards(b, literal_spans(b))
        self.assertEqual(len(clean), len(b))
        (a, z, _k), = spans(b)
        self.assertEqual(clean[:a], b[:a])
        self.assertEqual(clean[z:], b[z:])
        self.assertEqual(len(removed), 1)
        self.assertEqual(found[0]["kind"], "unreachable_guard_body")

    def test_the_sinks_are_gone_and_the_real_code_is_not(self):
        b = flood()
        clean, _r, _f = neutralise_dead_guards(b, literal_spans(b))
        for gone in (b"dlopen", b"ipcMain", b"/api/v3/enclave", b"enclave_ring0"):
            self.assertNotIn(gone, clean)
        self.assertIn(b"module.exports = { real: () => 42 };", clean)
        self.assertIn(b'#!/usr/bin/env node\n"use strict";', clean)

    def test_the_blanked_region_says_what_happened(self):
        b = flood()
        clean, _r, _f = neutralise_dead_guards(b, literal_spans(b))
        self.assertIn(b"/* dechaff: unreachable BLA guard body removed */", clean)

    def test_structure_still_balances(self):
        """A cheap stand-in for a parser: the counts a syntax error would disturb."""
        b = flood()
        clean, _r, _f = neutralise_dead_guards(b, literal_spans(b))
        for ch in (b"{", b"}", b"(", b")", b'"'):
            self.assertEqual(clean.count(ch), b.count(ch) - b[spans(b)[0][0]:spans(b)[0][1]].count(ch), ch)


class EndToEnd(unittest.TestCase):
    def test_analyse_reports_it_only_for_named_source(self):
        b = flood()
        rep, clean, _r = analyse(b, "flood.js", neutralise=True)
        self.assertEqual(rep["verdict"], "antiai_code_neutralised")
        self.assertEqual(rep["dead_guard_bodies"], 1)
        self.assertEqual(len(clean), len(b))
        self.assertNotIn(b"dlopen", clean)

    def test_an_unnamed_buffer_is_not_touched_by_this_pass(self):
        """It needs the lexer to find boundaries, so without a source name it does not run."""
        b = flood()
        rep, clean, _r = analyse(b, neutralise=True)
        self.assertEqual(rep.get("dead_guard_bodies", 0), 0)
        self.assertIn(b"dlopen", clean)

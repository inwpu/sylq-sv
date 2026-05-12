"""Unit tests for T-02: concurrent assertion skip visibility.

Tests cover:
  - _collect_assertions does not duplicate procedural immediate assertions
  - _collect_assertions collects module-level concurrent assertions
  - skip_reason is populated when Z3 conversion fails
  - _format_source_range handles pyslang SourceRange (buf+offset) without crashing
  - Final summary correctly counts verified vs SKIPPED assertions

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t02_skipped_assertions.py -v
"""

import sys
import os
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from engine.execution_engine import ExecutionEngine  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_node(class_name, **attrs):
    """Create a fake AST node identified by class name (engine uses __class__.__name__)."""
    fake_cls = type(class_name, (), {})
    instance = fake_cls()
    for k, v in attrs.items():
        setattr(instance, k, v)
    return instance


class _FakeSRBufOffset:
    """Simulates a pyslang 7 SourceRange with buf+offset (no .line/.column)."""
    class _Buf:
        id = 1

    class _Start:
        buffer = None
        offset = 1321

    start = _Start()
    start.buffer = _Buf()


class _FakeSRWithLine:
    """Simulates a SourceRange that exposes .line and .column directly."""
    class _Start:
        line = 42
        column = 7
        buffer = None

    start = _Start()


# ---------------------------------------------------------------------------
# Tests: _format_source_range
# ---------------------------------------------------------------------------

class TestFormatSourceRange(unittest.TestCase):

    def test_none_returns_unknown(self):
        self.assertEqual(ExecutionEngine._format_source_range(None), "<unknown>")

    def test_string_passthrough(self):
        self.assertEqual(ExecutionEngine._format_source_range("foo:12"), "foo:12")

    def test_buf_offset_style_no_repr(self):
        """buf+offset SourceRange must not produce the ugly 'object at 0x...' repr."""
        result = ExecutionEngine._format_source_range(_FakeSRBufOffset())
        self.assertNotIn("object at 0x", result)

    def test_buf_offset_style_contains_offset(self):
        result = ExecutionEngine._format_source_range(_FakeSRBufOffset())
        self.assertIn("1321", result)

    def test_line_col_style(self):
        result = ExecutionEngine._format_source_range(_FakeSRWithLine())
        self.assertIn("42", result)


# ---------------------------------------------------------------------------
# Tests: _collect_assertions — no duplication, correct collection
# ---------------------------------------------------------------------------

class TestCollectAssertions(unittest.TestCase):

    def setUp(self):
        self.engine = ExecutionEngine()

    def test_procedural_immediate_assert_statement_skipped(self):
        """ImmediateAssertStatementSyntax (procedural) must NOT be collected here."""
        node = _make_node('ImmediateAssertStatementSyntax')
        result = []
        self.engine._collect_assertions(node, 'mod', result)
        self.assertEqual(result, [])

    def test_procedural_immediate_assertion_statement_skipped(self):
        """ImmediateAssertionStatementSyntax (procedural) must NOT be collected here."""
        node = _make_node('ImmediateAssertionStatementSyntax')
        result = []
        self.engine._collect_assertions(node, 'mod', result)
        self.assertEqual(result, [])

    def test_module_level_immediate_member_collected(self):
        """ImmediateAssertionMemberSyntax (module-level) must be collected."""
        node = _make_node('ImmediateAssertionMemberSyntax')
        result = []
        self.engine._collect_assertions(node, 'mod', result)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['kind'], 'immediate')
        self.assertEqual(result[0]['module'], 'mod')
        self.assertIsNone(result[0]['z3_expr'])

    def test_concurrent_assertion_member_not_collected_by_syntax_walk(self):
        """T-11: ConcurrentAssertionMemberSyntax is now handled by the semantic walk
        (_collect_concurrent_assertions_semantic), NOT the syntax walk.
        _collect_assertions must NOT add it to the list."""
        node = _make_node('ConcurrentAssertionMemberSyntax')
        result = []
        self.engine._collect_assertions(node, 'mod', result)
        self.assertEqual(len(result), 0)

    def test_assume_property_not_collected_by_syntax_walk(self):
        """AssumePropertyStatementSyntax is also handled via semantic walk; syntax walk skips it."""
        node = _make_node('AssumePropertyStatementSyntax')
        result = []
        self.engine._collect_assertions(node, 'mod', result)
        self.assertEqual(len(result), 0)

    def test_mixed_nodes_count_correctly(self):
        """One module-level immediate + one concurrent + two procedurals (excluded).
        Syntax walk collects only the immediate (concurrent via semantic walk)."""
        nodes = [
            _make_node('ImmediateAssertionMemberSyntax'),
            _make_node('ConcurrentAssertionMemberSyntax'),   # skipped by syntax walk
            _make_node('ImmediateAssertStatementSyntax'),    # excluded (procedural)
            _make_node('ImmediateAssertionStatementSyntax'), # excluded (procedural)
        ]
        result = []
        for n in nodes:
            self.engine._collect_assertions(n, 'mod', result)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['kind'], 'immediate')

    def test_list_input_recurses_immediate_only(self):
        """Passing a list of concurrent nodes: all skipped by syntax walk → empty result."""
        nodes = [
            _make_node('ConcurrentAssertionMemberSyntax'),
            _make_node('ConcurrentAssertionMemberSyntax'),
        ]
        result = []
        self.engine._collect_assertions(nodes, 'mod', result)
        self.assertEqual(len(result), 0)

    def test_source_field_set_for_immediate(self):
        """Collected immediate assertion nodes must have a 'source' field."""
        node = _make_node('ImmediateAssertionMemberSyntax')
        result = []
        self.engine._collect_assertions(node, 'mod', result)
        self.assertIn('source', result[0])
        self.assertIsInstance(result[0]['source'], str)


# ---------------------------------------------------------------------------
# Tests: skip_reason populated on Z3 conversion failure
# ---------------------------------------------------------------------------

class TestSkipReason(unittest.TestCase):

    def setUp(self):
        self.engine = ExecutionEngine()

    def _make_assertion_info(self, node, kind='concurrent'):
        return {
            'node': node,
            'module': 'mod',
            'source': 'line 34',
            'kind': kind,
            'z3_expr': None,
        }

    def test_skip_reason_set_when_no_expr_node(self):
        """A concurrent assertion with no locatable expression must get skip_reason."""
        node = _make_node('ConcurrentAssertionMemberSyntax')
        info = self._make_assertion_info(node)
        visitor = types.SimpleNamespace(
            visit_expr=lambda *a: None,
            expr_to_z3=lambda *a: None,
        )
        self.engine._eval_assertion_expr(info, visitor, types.SimpleNamespace(), types.SimpleNamespace(), {})
        self.assertIn('skip_reason', info)
        self.assertIsNone(info['z3_expr'])

    def test_skip_reason_set_for_concurrent_without_temporal_info(self):
        """A concurrent assertion without temporal_info and without skip_reason must
        still get a skip_reason from _eval_assertion_expr when the expr cannot be found."""
        node = _make_node('ConcurrentAssertionMemberSyntax')
        info = self._make_assertion_info(node)
        visitor = types.SimpleNamespace(
            visit_expr=lambda *a: None,
            expr_to_z3=lambda *a: None,
        )
        self.engine._eval_assertion_expr(info, visitor, types.SimpleNamespace(), types.SimpleNamespace(), {})
        self.assertIn('skip_reason', info)
        self.assertIn('assertion expression', info['skip_reason'])

    def test_skip_reason_on_exception(self):
        """When expr_to_z3 raises, skip_reason must capture the exception message."""
        node = _make_node('ImmediateAssertionMemberSyntax')
        node.cond = object()  # non-None so expr_node is found

        def _bad_expr_to_z3(*a):
            raise ValueError("unsupported bitvec op")

        info = self._make_assertion_info(node, kind='immediate')
        visitor = types.SimpleNamespace(
            visit_expr=lambda *a: None,
            expr_to_z3=_bad_expr_to_z3,
        )
        self.engine._eval_assertion_expr(info, visitor, types.SimpleNamespace(), types.SimpleNamespace(), {})
        self.assertIn('skip_reason', info)
        self.assertIn("unsupported bitvec op", info['skip_reason'])
        self.assertIsNone(info['z3_expr'])

    def test_no_skip_reason_when_z3_expr_returned(self):
        """When expr_to_z3 succeeds, skip_reason must NOT be set and z3_expr must be populated."""
        from z3 import BoolVal
        node = _make_node('ImmediateAssertionMemberSyntax')
        node.cond = object()

        sentinel = BoolVal(True)

        info = self._make_assertion_info(node, kind='immediate')
        visitor = types.SimpleNamespace(
            visit_expr=lambda *a: None,
            expr_to_z3=lambda *a: sentinel,
        )
        self.engine._eval_assertion_expr(info, visitor, types.SimpleNamespace(), types.SimpleNamespace(), {})
        self.assertNotIn('skip_reason', info)
        self.assertIs(info['z3_expr'], sentinel)


# ---------------------------------------------------------------------------
# Tests: summary counting logic (mirrors main.py / timeout_exit counting)
# ---------------------------------------------------------------------------

class TestSummaryCounting(unittest.TestCase):

    def _assertions(self, flags):
        from z3 import BoolVal
        return [{'z3_expr': BoolVal(True) if f else None} for f in flags]

    def _count(self, assertions):
        n_verified = sum(1 for a in assertions if a.get('z3_expr') is not None)
        n_skipped = len(assertions) - n_verified
        return n_verified, n_skipped

    def test_all_verified(self):
        self.assertEqual(self._count(self._assertions([True, True])), (2, 0))

    def test_all_skipped(self):
        self.assertEqual(self._count(self._assertions([False, False])), (0, 2))

    def test_mixed_one_each(self):
        self.assertEqual(self._count(self._assertions([True, False])), (1, 1))

    def test_empty(self):
        self.assertEqual(self._count([]), (0, 0))

    def test_single_verified(self):
        self.assertEqual(self._count(self._assertions([True])), (1, 0))

    def test_single_skipped(self):
        self.assertEqual(self._count(self._assertions([False])), (0, 1))


if __name__ == '__main__':
    unittest.main()

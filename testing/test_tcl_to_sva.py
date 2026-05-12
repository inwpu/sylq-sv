"""Tests for tools/tcl_to_sva.py — JasperGold TCL → SystemVerilog SVA converter."""

import subprocess
import sys
import os
import textwrap
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))
from tcl_to_sva import (
    Property,
    parse_tcl_properties,
    classify_properties,
    generate_sv_module,
    generate_inline,
    _has_temporal,
    _normalise_expr,
)

TOOL = os.path.join(os.path.dirname(__file__), '..', 'tools', 'tcl_to_sva.py')
HACKATDAC_TCL = os.path.join(
    os.path.dirname(__file__), '..',
    'designs', 'benchmarks', 'hackatdac18', 'properties.tcl'
)


# ---------------------------------------------------------------------------
# _normalise_expr
# ---------------------------------------------------------------------------

class TestNormaliseExpr:
    def test_collapses_whitespace(self):
        assert _normalise_expr("a  &&   b") == "a && b"

    def test_strips_leading_trailing(self):
        assert _normalise_expr("  x  ") == "x"

    def test_no_change_on_clean(self):
        assert _normalise_expr("a && b") == "a && b"


# ---------------------------------------------------------------------------
# _has_temporal
# ---------------------------------------------------------------------------

class TestHasTemporal:
    def test_implication(self):
        assert _has_temporal("a |-> b")

    def test_next_cycle(self):
        assert _has_temporal("a |=> b")

    def test_no_temporal(self):
        assert not _has_temporal("a && b || c")

    def test_macro_no_temporal(self):
        assert not _has_temporal("`ADDR <= `END")


# ---------------------------------------------------------------------------
# parse_tcl_properties — single-line
# ---------------------------------------------------------------------------

class TestParseTclSingleLine:
    def _parse(self, text):
        return parse_tcl_properties(text)

    def test_single_assert(self):
        props = self._parse("assert -name p1 {a && b}")
        assert len(props) == 1
        assert props[0].kind == "assert"
        assert props[0].name == "p1"
        assert props[0].expr == "a && b"

    def test_single_cover(self):
        props = self._parse("cover -name cov1 {~reset}")
        assert len(props) == 1
        assert props[0].kind == "cover"
        assert props[0].name == "cov1"

    def test_multiple_directives(self):
        tcl = textwrap.dedent("""\
            assert -name p1 {a == b}
            assert -name p2 {c |-> d}
            cover  -name cov1 {e}
        """)
        props = self._parse(tcl)
        assert len(props) == 3
        assert props[0].name == "p1"
        assert props[1].name == "p2"
        assert props[2].kind == "cover"

    def test_ignores_comments_and_blank_lines(self):
        tcl = textwrap.dedent("""\
            # this is a comment
            assert -name p1 {a}

            # another comment
            assert -name p2 {b}
        """)
        props = self._parse(tcl)
        assert len(props) == 2

    def test_no_directives_returns_empty(self):
        assert self._parse("set foo bar\nproc run {} {}") == []

    def test_preserves_hierarchical_paths(self):
        props = self._parse("assert -name p1 {mod.sub.sig == 1}")
        assert "mod.sub.sig" in props[0].expr

    def test_preserves_macros(self):
        props = self._parse("assert -name p1 {`ADDR <= `END}")
        assert "`ADDR" in props[0].expr
        assert "`END" in props[0].expr

    def test_hex_literals_preserved(self):
        props = self._parse("assert -name p1 {x == 32'h1234_5678}")
        assert "32'h1234_5678" in props[0].expr

    def test_implication_operator_single(self):
        props = self._parse("assert -name p10 {(a == 1) |-> (b == 32)}")
        assert "|-> " in props[0].expr or "|->" in props[0].expr

    def test_next_cycle_operator(self):
        props = self._parse("assert -name p13 {fsm == DECODE |=> fsm != DECODE}")
        assert "|=>" in props[0].expr


# ---------------------------------------------------------------------------
# parse_tcl_properties — multi-line
# ---------------------------------------------------------------------------

class TestParseTclMultiLine:
    def test_multi_line_brace(self):
        tcl = textwrap.dedent("""\
            assert -name p1 {
                (a == b) &&
                (c == d)
            }
        """)
        props = parse_tcl_properties(tcl)
        assert len(props) == 1
        assert "a == b" in props[0].expr
        assert "c == d" in props[0].expr

    def test_mixed_single_and_multi(self):
        tcl = textwrap.dedent("""\
            assert -name p1 {a && b}
            assert -name p2 {
                c ||
                d
            }
        """)
        props = parse_tcl_properties(tcl)
        assert len(props) == 2
        assert props[0].expr == "a && b"
        assert "c" in props[1].expr and "d" in props[1].expr


# ---------------------------------------------------------------------------
# classify_properties
# ---------------------------------------------------------------------------

class TestClassifyProperties:
    def _make(self, kind, name, expr):
        return Property(kind=kind, name=name, expr=expr, line_no=0)

    def test_boolean_assert(self):
        p = self._make("assert", "p1", "a && b")
        cats = classify_properties([p])
        assert p in cats['boolean_assert']
        assert cats['temporal_assert'] == []
        assert cats['cover'] == []

    def test_temporal_assert_implication(self):
        p = self._make("assert", "p10", "a |-> b")
        cats = classify_properties([p])
        assert p in cats['temporal_assert']
        assert cats['boolean_assert'] == []

    def test_temporal_assert_next(self):
        p = self._make("assert", "p13", "a |=> b")
        cats = classify_properties([p])
        assert p in cats['temporal_assert']

    def test_cover(self):
        p = self._make("cover", "cov1", "a && b")
        cats = classify_properties([p])
        assert p in cats['cover']
        assert cats['boolean_assert'] == []

    def test_mixed(self):
        props = [
            self._make("assert", "p1", "a"),
            self._make("assert", "p2", "b |-> c"),
            self._make("cover", "c1", "d"),
        ]
        cats = classify_properties(props)
        assert len(cats['boolean_assert']) == 1
        assert len(cats['temporal_assert']) == 1
        assert len(cats['cover']) == 1


# ---------------------------------------------------------------------------
# generate_sv_module
# ---------------------------------------------------------------------------

class TestGenerateSvModule:
    def _props(self):
        return [
            Property("assert", "p1", "a && b", 1),
            Property("assert", "p2", "x |-> y", 2),
            Property("cover", "c1", "z", 3),
        ]

    def test_module_header(self):
        sv = generate_sv_module(self._props(), "my_props", "clk", "rst", None, True)
        assert "module my_props" in sv
        assert "input logic clk" in sv
        assert "input logic rst" in sv
        assert "endmodule" in sv

    def test_no_rst_port(self):
        sv = generate_sv_module(self._props(), "my_props", "clk", None, None, True)
        assert "input logic rst" not in sv

    def test_boolean_assert_emitted(self):
        sv = generate_sv_module(self._props(), "m", "clk", None, None, True)
        assert "assert property (@(posedge clk) a && b);" in sv

    def test_temporal_assert_emitted(self):
        sv = generate_sv_module(self._props(), "m", "clk", None, None, True)
        assert "assert property (@(posedge clk) x |-> y);" in sv

    def test_cover_included(self):
        sv = generate_sv_module(self._props(), "m", "clk", None, None, include_covers=True)
        assert "cover property (@(posedge clk) z);" in sv
        assert "// SKIPPED" not in sv

    def test_cover_skipped(self):
        sv = generate_sv_module(self._props(), "m", "clk", None, None, include_covers=False)
        # Active statement must not appear; commented-out form is OK
        assert "    cover property" not in sv
        assert "SKIPPED" in sv

    def test_bind_hint_emitted(self):
        sv = generate_sv_module(self._props(), "my_props", "clk", "rst", "mr_soc", True)
        assert "bind mr_soc my_props" in sv
        assert ".clk(clk)" in sv
        assert ".rst(rst)" in sv

    def test_no_bind_hint_when_not_requested(self):
        sv = generate_sv_module(self._props(), "m", "clk", None, None, True)
        # No active bind statement (the word "bind" may appear in comments)
        assert "// bind " not in sv

    def test_property_names_as_comments(self):
        sv = generate_sv_module(self._props(), "m", "clk", None, None, True)
        assert "// p1" in sv
        assert "// p2" in sv


# ---------------------------------------------------------------------------
# generate_inline
# ---------------------------------------------------------------------------

class TestGenerateInline:
    def _props(self):
        return [
            Property("assert", "p1", "a && b", 1),
            Property("cover", "c1", "z", 2),
        ]

    def test_assert_line(self):
        out = generate_inline(self._props(), "clk", True)
        assert "assert property (@(posedge clk) a && b);" in out
        assert "module" not in out

    def test_cover_included(self):
        out = generate_inline(self._props(), "clk", include_covers=True)
        assert "cover property" in out

    def test_cover_skipped(self):
        out = generate_inline(self._props(), "clk", include_covers=False)
        assert "cover (skipped)" in out


# ---------------------------------------------------------------------------
# Hack@DAC integration — parse the real file
# ---------------------------------------------------------------------------

@pytest.mark.skipif(
    not os.path.isfile(HACKATDAC_TCL),
    reason="Hack@DAC18 properties.tcl not present"
)
class TestHackAtDacIntegration:
    def test_parse_count(self):
        with open(HACKATDAC_TCL) as fh:
            text = fh.read()
        props = parse_tcl_properties(text)
        assert len(props) == 20

    def test_cover_count(self):
        with open(HACKATDAC_TCL) as fh:
            text = fh.read()
        props = parse_tcl_properties(text)
        covers = [p for p in props if p.kind == "cover"]
        assert len(covers) == 1
        assert covers[0].name == "HACKDAC_p5"

    def test_temporal_count(self):
        with open(HACKATDAC_TCL) as fh:
            text = fh.read()
        props = parse_tcl_properties(text)
        cats = classify_properties(props)
        assert len(cats['temporal_assert']) == 5

    def test_temporal_names(self):
        with open(HACKATDAC_TCL) as fh:
            text = fh.read()
        props = parse_tcl_properties(text)
        cats = classify_properties(props)
        names = {p.name for p in cats['temporal_assert']}
        assert "HACKDAC_p10" in names
        assert "HACKDAC_p13" in names
        assert "HACKDAC_p14" in names
        assert "HACKDAC_p27" in names
        assert "HACKDAC_p29" in names

    def test_no_character_spacing(self):
        with open(HACKATDAC_TCL) as fh:
            text = fh.read()
        props = parse_tcl_properties(text)
        for p in props:
            # If char-spacing bug reappears, identifiers will have spaces
            assert "s o c" not in p.expr
            assert "r i s c" not in p.expr

    def test_hierarchical_paths_intact(self):
        with open(HACKATDAC_TCL) as fh:
            text = fh.read()
        props = parse_tcl_properties(text)
        p10 = next(p for p in props if p.name == "HACKDAC_p10")
        assert "adbg_tap_top.passchk" in p10.expr
        # Source has "adbg_tap_top .bitindex" (space before dot) — preserved as-is
        assert "adbg_tap_top" in p10.expr and "bitindex" in p10.expr

    def test_generate_module_valid_structure(self):
        with open(HACKATDAC_TCL) as fh:
            text = fh.read()
        props = parse_tcl_properties(text)
        sv = generate_sv_module(props, "hackatdac_props", "clk", "rst", "mr_soc", True)
        assert "module hackatdac_props" in sv
        assert "endmodule" in sv
        assert sv.count("assert property") == 19
        assert sv.count("cover property") == 1


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------

class TestCLI:
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, TOOL, *args],
            capture_output=True, text=True
        )

    def test_help(self):
        r = self._run("--help")
        assert r.returncode == 0
        assert "JasperGold" in r.stdout or "JasperGold" in r.stderr

    def test_missing_file(self):
        r = self._run("/nonexistent/file.tcl")
        assert r.returncode == 1
        assert "not found" in r.stderr

    def test_inline_mode(self, tmp_path):
        tcl = tmp_path / "t.tcl"
        tcl.write_text("assert -name p1 {a && b}\n")
        r = self._run(str(tcl), "--mode", "inline")
        assert r.returncode == 0
        assert "assert property" in r.stdout
        assert "module" not in r.stdout

    def test_module_mode_default(self, tmp_path):
        tcl = tmp_path / "t.tcl"
        tcl.write_text("assert -name p1 {a && b}\n")
        r = self._run(str(tcl))
        assert r.returncode == 0
        assert "module" in r.stdout
        assert "endmodule" in r.stdout

    def test_output_file(self, tmp_path):
        tcl = tmp_path / "t.tcl"
        out = tmp_path / "out.sv"
        tcl.write_text("assert -name p1 {a}\nassert -name p2 {b |-> c}\n")
        r = self._run(str(tcl), "-o", str(out))
        assert r.returncode == 0
        assert out.exists()
        content = out.read_text()
        assert "assert property" in content

    def test_no_covers_flag(self, tmp_path):
        tcl = tmp_path / "t.tcl"
        tcl.write_text("cover -name c1 {x}\n")
        r = self._run(str(tcl), "--no-covers")
        assert r.returncode == 0
        assert "    cover property" not in r.stdout   # no active statement
        assert "SKIPPED" in r.stdout

    def test_summary_to_stderr(self, tmp_path):
        tcl = tmp_path / "t.tcl"
        tcl.write_text("assert -name p1 {a}\n")
        r = self._run(str(tcl), "--summary")
        assert "Parsed" in r.stderr      # summary goes to stderr
        assert "Parsed" not in r.stdout  # stdout stays clean (SVA only)

    def test_bind_top_hint(self, tmp_path):
        tcl = tmp_path / "t.tcl"
        tcl.write_text("assert -name p1 {a}\n")
        r = self._run(str(tcl), "--bind-top", "my_top")
        assert "bind my_top" in r.stdout

    @pytest.mark.skipif(
        not os.path.isfile(HACKATDAC_TCL),
        reason="Hack@DAC18 properties.tcl not present"
    )
    def test_hackatdac_full_run(self, tmp_path):
        out = tmp_path / "props.sv"
        r = self._run(
            HACKATDAC_TCL,
            "--clk", "clk", "--rst", "rst",
            "--module", "hackatdac_props",
            "--bind-top", "mr_soc",
            "--summary",
            "-o", str(out),
        )
        assert r.returncode == 0
        assert out.exists()
        content = out.read_text()
        assert "module hackatdac_props" in content
        assert content.count("assert property") == 19
        assert content.count("cover property") == 1
        assert "bind mr_soc" in content

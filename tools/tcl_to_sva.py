#!/usr/bin/env python3
"""Convert JasperGold TCL property assertions to SystemVerilog SVA.

Input format (JasperGold TCL, e.g. Hack@DAC properties.tcl):
    assert -name PROP_NAME {EXPR}
    cover  -name PROP_NAME {EXPR}

Output:
  --mode module  (default)
      A standalone SVA module.  Signals from the DUT are made accessible
      via a bind statement (see --bind-top option) or by adding the module
      as an instantiated checker alongside the DUT.

  --mode inline
      Just the assert/cover lines, suitable for pasting inside an existing
      always block or module body.

Handles:
  * Pure boolean assertions  (no temporal operators)
  * SVA implications:  |->  (same-cycle)  |=>  (next-cycle → kept as |=>)
  * Macro references `` `NAME `` – preserved as-is; define with +define+
  * Hierarchical signal paths (a.b.c) – preserved; accessible via bind
  * cover directives – converted to cover property or skipped (--no-covers)

Example:
    python3 tools/tcl_to_sva.py designs/benchmarks/hackatdac18/properties.tcl \\
        --clk clk --rst rst --module hackatdac_props --bind-top mr_soc \\
        -o designs/benchmarks/hackatdac18/hackatdac_props.sv

    # Analyze with SylQ-SV:
    python3 -m main --sv 1 designs/benchmarks/hackatdac18/hackatdac_props.sv \\
        designs/benchmarks/hackatdac18/hackatdac18-2018-soc/...

    # Or add bind to the design and analyze the top:
    # bind mr_soc hackatdac_props props_i(.clk(clk), .rst(rst));
"""

import argparse
import re
import sys
import os
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class Property:
    kind: str       # "assert" | "cover"
    name: str
    expr: str
    line_no: int


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_tcl_properties(text: str) -> List[Property]:
    """Extract all assert/cover directives from JasperGold TCL content.

    Handles single-line and multi-line {expr} blocks.
    """
    props: List[Property] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        m = re.match(r'^(assert|cover)\s+-name\s+(\S+)\s+(.*)', line)
        if m:
            kind = m.group(1)
            name = m.group(2)
            rest = m.group(3).strip()
            # Collect brace-delimited expression (may span lines)
            expr_raw, i = _collect_brace_expr(lines, i, rest)
            expr = _normalise_expr(expr_raw)
            props.append(Property(kind=kind, name=name, expr=expr, line_no=i))
        else:
            i += 1
    return props


def _collect_brace_expr(lines: List[str], start_idx: int, first_rest: str) -> tuple:
    """Collect everything between the opening { and matching closing }."""
    depth = 0
    parts: List[str] = []   # one string per line-fragment (preserves whole tokens)
    i = start_idx
    text_to_scan = first_rest
    while i < len(lines):
        line_buf: List[str] = []
        for ch in text_to_scan:
            if ch == '{':
                depth += 1
                if depth > 1:       # nested brace — keep it in the expression
                    line_buf.append(ch)
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    parts.append(''.join(line_buf))
                    return ' '.join(p for p in parts if p.strip()), i + 1
                else:
                    line_buf.append(ch)
            elif depth > 0:
                line_buf.append(ch)
        parts.append(''.join(line_buf))
        i += 1
        if i < len(lines):
            text_to_scan = lines[i].strip()
    return ' '.join(parts), i


def _normalise_expr(expr: str) -> str:
    """Light normalisation: collapse whitespace."""
    return re.sub(r'\s+', ' ', expr).strip()


# ---------------------------------------------------------------------------
# Analysis helpers
# ---------------------------------------------------------------------------

def _has_temporal(expr: str) -> bool:
    """Return True if the expression contains any SVA temporal operator."""
    return bool(re.search(r'\|->|\|=>', expr))


def classify_properties(props: List[Property]) -> dict:
    """Split into boolean, temporal-implication, and cover categories."""
    result = {'boolean_assert': [], 'temporal_assert': [], 'cover': [], 'skipped': []}
    for p in props:
        if p.kind == 'cover':
            result['cover'].append(p)
        elif _has_temporal(p.expr):
            result['temporal_assert'].append(p)
        else:
            result['boolean_assert'].append(p)
    return result


# ---------------------------------------------------------------------------
# Code generation
# ---------------------------------------------------------------------------

def generate_sv_module(
    props: List[Property],
    module_name: str,
    clk: str,
    rst: Optional[str],
    bind_top: Optional[str],
    include_covers: bool,
    no_color: bool = False,
) -> str:
    """Generate a SystemVerilog SVA module from parsed properties."""
    categories = classify_properties(props)
    n_assert = len(categories['boolean_assert']) + len(categories['temporal_assert'])
    n_cover  = len(categories['cover'])

    out: List[str] = []
    out.append("// Auto-generated by tools/tcl_to_sva.py — do not edit manually.")
    out.append(f"// Source: JasperGold TCL → SystemVerilog SVA")
    out.append("//")
    out.append(f"// Properties: {n_assert} assertions, {n_cover} cover directive(s)")
    out.append("//")
    out.append("// Signal accessibility note:")
    out.append("//   Hierarchical paths (a.b.c) inside assertions are visible only when this")
    out.append("//   module is bound into the design scope with 'bind'.  See --bind-top.")
    out.append("//   Alternatively, expose the required signals as ports and wire them up")
    out.append("//   in an instantiation wrapper.")
    out.append("")

    # Module header
    port_lines = [f"    input logic {clk}"]
    if rst:
        port_lines.append(f"    input logic {rst}")
    out.append(f"module {module_name} (")
    out.append(",\n".join(port_lines))
    out.append(");")
    out.append("")

    # Emit boolean assertions
    if categories['boolean_assert']:
        out.append("    // ---- Boolean assertions (checked every posedge clk) ----")
        for p in categories['boolean_assert']:
            out.append(f"    // {p.name}")
            out.append(f"    assert property (@(posedge {clk}) {p.expr}); // {p.name}")
            out.append("")

    # Emit temporal assertions
    if categories['temporal_assert']:
        out.append("    // ---- Temporal assertions (|-> / |=>) ----")
        for p in categories['temporal_assert']:
            out.append(f"    // {p.name}")
            out.append(f"    assert property (@(posedge {clk}) {p.expr}); // {p.name}")
            out.append("")

    # Emit cover properties
    if categories['cover']:
        out.append("    // ---- Cover directives ----")
        for p in categories['cover']:
            if include_covers:
                out.append(f"    // {p.name}")
                out.append(f"    cover property (@(posedge {clk}) {p.expr}); // {p.name}")
            else:
                out.append(f"    // SKIPPED (cover): {p.name}")
                out.append(f"    // cover property (@(posedge {clk}) {p.expr});")
            out.append("")

    out.append("endmodule")
    out.append("")

    # Bind hint
    if bind_top:
        out.append(f"// ---- Bind statement (add to design or a separate file) ----")
        ports = f".{clk}({clk})"
        if rst:
            ports += f", .{rst}({rst})"
        out.append(f"// bind {bind_top} {module_name} {module_name}_inst({ports});")
        out.append("")

    return "\n".join(out)


def generate_inline(
    props: List[Property],
    clk: str,
    include_covers: bool,
) -> str:
    """Generate just the assert/cover lines (no module wrapper)."""
    out: List[str] = []
    for p in props:
        if p.kind == 'assert':
            out.append(f"    assert property (@(posedge {clk}) {p.expr}); // {p.name}")
        elif p.kind == 'cover' and include_covers:
            out.append(f"    cover property  (@(posedge {clk}) {p.expr}); // {p.name}")
        else:
            out.append(f"    // cover (skipped): {p.name}: {p.expr[:60]}...")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Summary report
# ---------------------------------------------------------------------------

def print_summary(props: List[Property]) -> None:
    cats = classify_properties(props)
    print(f"\nParsed {len(props)} directives from TCL:", file=sys.stderr)
    print(f"  Boolean assertions : {len(cats['boolean_assert'])}", file=sys.stderr)
    for p in cats['boolean_assert']:
        print(f"    {p.name}", file=sys.stderr)
    print(f"  Temporal assertions: {len(cats['temporal_assert'])}", file=sys.stderr)
    for p in cats['temporal_assert']:
        ops = re.findall(r'\|->|\|=>', p.expr)
        print(f"    {p.name}  (operators: {', '.join(set(ops))})", file=sys.stderr)
    print(f"  Cover directives   : {len(cats['cover'])}", file=sys.stderr)
    for p in cats['cover']:
        print(f"    {p.name}", file=sys.stderr)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Convert JasperGold TCL property assertions to SystemVerilog SVA.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("tcl_file", help="Path to JasperGold .tcl properties file")
    parser.add_argument("--clk", default="clk", metavar="SIGNAL",
                        help="Clock signal name (default: clk)")
    parser.add_argument("--rst", default=None, metavar="SIGNAL",
                        help="Reset signal name (optional port)")
    parser.add_argument("--module", default=None, metavar="NAME",
                        help="Output module name (default: <tcl_stem>_props)")
    parser.add_argument("--bind-top", default=None, metavar="TOP",
                        help="Emit a commented 'bind TOP MODULE inst(...)' hint")
    parser.add_argument("--mode", choices=["module", "inline"], default="module",
                        help="Output mode: 'module' (default) or 'inline'")
    parser.add_argument("--no-covers", action="store_true",
                        help="Skip cover directives (comment them out)")
    parser.add_argument("-o", "--output", default=None, metavar="FILE",
                        help="Write output to FILE (default: stdout)")
    parser.add_argument("--summary", action="store_true",
                        help="Print a summary of parsed properties to stderr")
    args = parser.parse_args()

    if not os.path.isfile(args.tcl_file):
        print(f"Error: file not found: {args.tcl_file}", file=sys.stderr)
        return 1

    with open(args.tcl_file) as fh:
        text = fh.read()

    props = parse_tcl_properties(text)
    if not props:
        print("Warning: no assert/cover directives found in the TCL file.", file=sys.stderr)
        return 0

    if args.summary:
        print_summary(props)

    stem = os.path.splitext(os.path.basename(args.tcl_file))[0]
    module_name = args.module or f"{stem}_props"
    include_covers = not args.no_covers

    if args.mode == "module":
        sv_text = generate_sv_module(
            props, module_name, args.clk, args.rst,
            args.bind_top, include_covers,
        )
    else:
        sv_text = generate_inline(props, args.clk, include_covers)

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(sv_text)
        print(f"Written {len(props)} properties to {args.output}", file=sys.stderr)
    else:
        print(sv_text)

    return 0


if __name__ == "__main__":
    sys.exit(main())

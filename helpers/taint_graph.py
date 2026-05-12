"""T-19: Taint Graph (TG) visualization — Pathfinder-inspired.

Builds a directed dependency graph from symbolic path endpoint stores:
  Nodes  = signals (module.signal keys from all_stores)
  Edges  = A → B if B's Z3 expression contains Z3 variables that also appear in A
  Source = TAINT_ synthetic nodes (red diamonds)
  Sink   = explicitly named sink signal (orange double-octagon)
  Tainted = any other signal whose expression contains a TAINT_ variable (yellow box)

Outputs:
  <base>.dot   — Graphviz DOT file (render with: dot -Tpng <base>.dot -o <base>.png)
  <base>.json  — machine-readable summary

NetworkX is optional; DOT output works without it.
"""

from __future__ import annotations

import json
from logger import logger

try:
    import networkx as nx
    _HAS_NX = True
except ImportError:  # pragma: no cover
    _HAS_NX = False


def _var_names(expr) -> set[str]:
    """Return set of Z3 variable name strings in *expr*; empty set on any error."""
    try:
        from z3 import is_expr
        from z3 import z3util
        if not is_expr(expr):
            return set()
        return {str(v) for v in z3util.get_vars(expr)}
    except Exception:
        return set()


def _safe_dot_id(s: str) -> str:
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def build_and_write_taint_graph(
    all_stores: dict,
    tainted_z3_vars: list,
    sink_signal: str,
    output_base: str,
) -> None:
    """Build and persist a Taint Graph.

    Args:
        all_stores:       {module.signal: z3_expr} from the violating path endpoint.
        tainted_z3_vars:  list of z3.ExprRef whose str() starts with 'TAINT_'.
        sink_signal:      bare signal name of the sink (used for node annotation).
        output_base:      file path prefix; writes <output_base>.dot and .json.
    """
    taint_var_names: set[str] = {str(v) for v in tainted_z3_vars}

    # Classify signals: tainted (carries ≥1 TAINT_ var) vs clean
    tainted_signals: dict[str, set[str]] = {}  # key → set of TAINT_ var names
    signal_vars: dict[str, set[str]] = {}       # key → all var names in expr

    for key, expr in all_stores.items():
        vnames = _var_names(expr)
        signal_vars[key] = vnames
        taint_hit = vnames & taint_var_names
        if taint_hit:
            tainted_signals[key] = taint_hit

    if _HAS_NX:
        G = _build_nx_graph(taint_var_names, tainted_signals, signal_vars, sink_signal)
        _write_dot_nx(G, output_base)
        _write_json_nx(G, tainted_signals, taint_var_names, sink_signal, output_base)
    else:
        _write_dot_simple(taint_var_names, tainted_signals, sink_signal, output_base)
        _write_json_simple(tainted_signals, taint_var_names, sink_signal, output_base)

    logger.info(
        "  T-19: Taint Graph → %s.dot / %s.json  "
        "(%d tainted signals, %d TAINT_ sources)",
        output_base, output_base,
        len(tainted_signals), len(taint_var_names),
    )


# ---------------------------------------------------------------------------
# Graph building (NetworkX)
# ---------------------------------------------------------------------------

def _build_nx_graph(
    taint_var_names: set[str],
    tainted_signals: dict[str, set[str]],
    signal_vars: dict[str, set[str]],
    sink_signal: str,
) -> "nx.DiGraph":
    G = nx.DiGraph()

    # Synthetic TAINT_ source nodes
    for tv in taint_var_names:
        G.add_node(tv, kind="source")

    # Tainted signal nodes
    for key, taint_vars in tainted_signals.items():
        is_sink = key.endswith(f".{sink_signal}") or key == sink_signal
        G.add_node(key, kind="sink" if is_sink else "tainted", taint_vars=sorted(taint_vars))
        # Edge: TAINT_ var → this signal
        for tv in taint_vars:
            G.add_edge(tv, key)

    # Edges between tainted signals: A → B if B's vars overlap A's vars (excluding TAINT_ vars)
    tainted_keys = list(tainted_signals.keys())
    for i, key_a in enumerate(tainted_keys):
        vars_a = signal_vars.get(key_a, set()) - taint_var_names
        for key_b in tainted_keys[i + 1:]:
            vars_b = signal_vars.get(key_b, set()) - taint_var_names
            shared = vars_a & vars_b
            if shared:
                # Heuristic: edge from whichever has fewer taint-free vars (closer to source)
                if len(vars_a) <= len(vars_b):
                    G.add_edge(key_a, key_b, shared=sorted(shared))
                else:
                    G.add_edge(key_b, key_a, shared=sorted(shared))

    return G


# ---------------------------------------------------------------------------
# DOT output (NetworkX)
# ---------------------------------------------------------------------------

def _write_dot_nx(G: "nx.DiGraph", output_base: str) -> None:
    lines = ["digraph TaintGraph {", "  rankdir=LR;", "  node [fontname=Helvetica];"]
    for node, data in G.nodes(data=True):
        nid = _safe_dot_id(node)
        kind = data.get("kind", "")
        if kind == "source":
            attr = "shape=diamond, style=filled, fillcolor=red, fontcolor=white"
        elif kind == "sink":
            attr = "shape=doubleoctagon, style=filled, fillcolor=orange"
        else:
            attr = "shape=box, style=filled, fillcolor=lightyellow"
        lines.append(f"  {nid} [{attr}];")
    for src, dst in G.edges():
        lines.append(f"  {_safe_dot_id(src)} -> {_safe_dot_id(dst)};")
    lines.append("}")
    _write_file(f"{output_base}.dot", "\n".join(lines))


def _write_json_nx(
    G: "nx.DiGraph",
    tainted_signals: dict,
    taint_var_names: set,
    sink_signal: str,
    output_base: str,
) -> None:
    payload = {
        "flow_detected": True,
        "sink": sink_signal,
        "taint_sources": sorted(taint_var_names),
        "tainted_signals": {k: sorted(v) for k, v in tainted_signals.items()},
        "nodes": [{"id": n, **{k: (list(v) if isinstance(v, (set, list)) else v)
                               for k, v in d.items()}}
                  for n, d in G.nodes(data=True)],
        "edges": [{"from": s, "to": t} for s, t in G.edges()],
    }
    _write_file(f"{output_base}.json", json.dumps(payload, indent=2, default=str))


# ---------------------------------------------------------------------------
# DOT output (no NetworkX)
# ---------------------------------------------------------------------------

def _write_dot_simple(
    taint_var_names: set[str],
    tainted_signals: dict[str, set[str]],
    sink_signal: str,
    output_base: str,
) -> None:
    lines = ["digraph TaintGraph {", "  rankdir=LR;", "  node [fontname=Helvetica];"]
    for tv in taint_var_names:
        lines.append(
            f"  {_safe_dot_id(tv)} [shape=diamond, style=filled, fillcolor=red, fontcolor=white];"
        )
    for key, taint_vars in tainted_signals.items():
        is_sink = key.endswith(f".{sink_signal}") or key == sink_signal
        attr = ("shape=doubleoctagon, style=filled, fillcolor=orange"
                if is_sink else "shape=box, style=filled, fillcolor=lightyellow")
        lines.append(f"  {_safe_dot_id(key)} [{attr}];")
        for tv in taint_vars:
            lines.append(f"  {_safe_dot_id(tv)} -> {_safe_dot_id(key)};")
    lines.append("}")
    _write_file(f"{output_base}.dot", "\n".join(lines))


def _write_json_simple(
    tainted_signals: dict,
    taint_var_names: set,
    sink_signal: str,
    output_base: str,
) -> None:
    payload = {
        "flow_detected": True,
        "sink": sink_signal,
        "taint_sources": sorted(taint_var_names),
        "tainted_signals": {k: sorted(v) for k, v in tainted_signals.items()},
    }
    _write_file(f"{output_base}.json", json.dumps(payload, indent=2))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_file(path: str, content: str) -> None:
    try:
        with open(path, "w") as f:
            f.write(content)
    except OSError as e:
        logger.warning("T-19: could not write %s: %s", path, e)

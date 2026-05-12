# Main execution engine that orchestrates symbolic execution of SystemVerilog designs

from z3 import Solver, ExprRef
from z3 import z3util
from .execution_manager import ExecutionManager
from .symbolic_state import SymbolicState
from .cfg import CFG
from .combinational import build_comb_metadata, evaluate_dirty_comb
from .dfs_iterator import (
    DFSCrossModuleIterator,
    LazyProduct,
    ReplayableMergeResults,
    partition_blocks,
)
from typing import Optional, List
import os
import time
import gc
from math import prod
from helpers.utils import to_binary
import pyslang.syntax as ps_stx
import pyslang.ast as ps_ast
from helpers.slang_helpers import get_module_name, init_state
from logger import logger

# T-17: ML-guided path prioritization (import deferred; absent when not installed)
try:
    from engine.ml_path_ranker import MLPathRanker as _MLPathRanker  # noqa: F401
except Exception:
    _MLPathRanker = None  # type: ignore[assignment,misc]

# Maximum number of cycle-N merged paths to materialise when building the
# ITE-encoded seed store for cycle N+1.  Paths beyond this cap are folded
# into the ITE's else-branch (last collected path acts as the default).
# Raising this gives a more precise inter-cycle state transfer at the cost
# of larger Z3 expressions; lowering it reduces ITE depth but may miss some
# reachable register states.
_MAX_ADVANCE_PATHS: int = 100

# Tuple of PySlang AST node types that represent conditional/loop statements
CONDITIONALS = (
    ps_stx.ConditionalStatementSyntax,
    ps_stx.CaseStatementSyntax,
    ps_stx.ForeachLoopStatementSyntax,
    ps_stx.ForLoopStatementSyntax,
    ps_stx.LoopStatementSyntax,
    ps_stx.DoWhileStatementSyntax
)
class ExecutionEngine:
    # Drives the entire symbolic execution process
    module_depth: int = 0  # Tracks current module nesting depth during execution
    debug: bool = False    # Boolean flag to enable debug output
    done: bool = False     # Boolean flag indicating if execution is complete
    timeout: bool = False  # Set to True by main.py timeout handler to request early stop

    def check_pc_SAT(self, s: Solver, constraint: ExprRef) -> bool:
        """Check if pc is satisfiable before taking path."""
        # the push adds a backtracking point if unsat
        s.push()
        s.add(constraint)
        result = s.check()
        if str(result) == "sat":
            return True
        else:
            s.pop()
            return False

    def check_dup(self, m: ExecutionManager) -> bool:
        """Checks if the current path is a duplicate/worth exploring."""
        for i in range(len(m.path_code)):
            if m.path_code[i] == "1" and i in m.completed:
                return True
        return False

    def solve_pc(self, s: Solver) -> bool:
        """Solves path condition using Z3"""
        result = str(s.check())
        if str(result) == "sat":
            model = s.model()
            return True
        else:
            return False

    def seen_all_cases(self, m: ExecutionManager, bit_index: int, nested_ifs: int) -> bool:
        """Checks if we've seen all the cases for this index in the bit string.
        We know there are no more nested conditionals within the block, just want to check 
        that we have seen the path where this bit was turned on but the thing to the left of it
        could vary."""
        # first check if things less than me have been added.
        # so index 29 shouldnt be completed before 30
        for i in range(bit_index + 1, 32):
            if not i in m.completed:
                return False
        count = 0
        seen = m.seen
        for path in seen[m.curr_module]:
            if path[bit_index] == '1':
                count += 1
        if count >  2 * nested_ifs:
            return True
        return False

    def collect_all_instances(self, instance: ps_ast.Symbol, out: list) -> None:
        """Recursively collect this Instance symbol and all nested sub-instances depth-first."""
        out.append(instance)
        body = getattr(instance, 'body', getattr(instance, 'instanceBody', None))
        if body is None:
            return
        for member in body:
            if member.kind == ps_ast.SymbolKind.Instance:
                self.collect_all_instances(member, out)



    def populate_child_paths(self, manager: ExecutionManager) -> None:
        """Populates child path codes based on number of paths."""
        for child in manager.child_num_paths:
            manager.child_path_codes[child] = []
            if manager.piece_wise:
                manager.child_path_codes[child] = []
                for i in manager.child_range:
                    manager.child_path_codes[child].append(to_binary(i))
            else:
                for i in range(manager.child_num_paths[child]):
                    manager.child_path_codes[child].append(to_binary(i))

    def populate_seen_mod(self, manager: ExecutionManager) -> None:
        """Populates child path codes but in a format to keep track of corresponding states that we've seen."""
        for child in manager.child_num_paths:
            manager.seen_mod[child] = {}
            if manager.piece_wise:
                for i in manager.child_range:
                    manager.seen_mod[child][(to_binary(i))] = {}
            else:
                for i in range(manager.child_num_paths[child]):
                    manager.seen_mod[child][(to_binary(i))] = {}

    def explore_block(self, visitor, manager: ExecutionManager, state_template: SymbolicState,
                      module_name: str, cfg: CFG, modules_dict: dict) -> List[dict]:
        """Explore all paths through a single always block (Paper §3.3). Returns a list of
        {'pc': list of z3 constraints, 'store': {signal: expr}} per feasible path."""
        prev_curr_module = manager.curr_module
        manager.curr_module = module_name
        num_paths = cfg.get_path_count()
        count_str = "?" if num_paths < 0 else str(num_paths)
        logger.debug("explore_block: {} ({} paths)".format(module_name, count_str))
        results = []

        # T-17: ML-guided path prioritization — reorder paths before exploration
        _ml_ranker = getattr(self, "_ml_ranker", None)
        from .cfg import LazyPaths
        _raw_paths = cfg.get_paths()
        if _ml_ranker is not None and not isinstance(_raw_paths, LazyPaths):
            _paths_to_explore = _ml_ranker.rank_paths(
                list(_raw_paths), cfg, module_name, manager
            )
        else:
            _paths_to_explore = _raw_paths

        try:
            for path_idx, path in enumerate(_paths_to_explore):
                if self.debug and (
                    path_idx == 0 or (path_idx + 1) % 100 == 0
                    or (num_paths >= 0 and path_idx == num_paths - 1)
                ):
                    logger.debug("  path {}/{}".format(path_idx + 1, count_str))
                manager.ignore = False
                manager.abandon = False
                path_state = state_template.fresh_for_block(module_name,
                    state_template.snapshot(module_name))

                # base_store already has CA outputs baked in (one-shot pass in
                # execute_sv). Starts clean — only writes during the path dirty
                # their dependents, and evaluate_dirty_comb re-runs just those.

                _t0_path = time.monotonic()
                self._execute_cfg_path(visitor, manager, path_state, module_name,
                                       cfg, path, modules_dict)
                _t_path = time.monotonic() - _t0_path

                try:
                    constraints = list(path_state.pc.assertions())
                except Exception:
                    constraints = []
                try:
                    path_state.pc.set("timeout", 10000)
                except Exception:
                    pass
                is_feasible = not constraints or str(path_state.pc.check()) == "sat"
                _path_result: dict = {
                    "pc": constraints,
                    "store": dict(path_state.store.get(module_name, {})),
                }

                # T-17: build ML record dict and embed in result for main-process write.
                # Done here (in possibly-forked worker) but written in main process after
                # parallel_explore_blocks() returns, avoiding concurrent-write corruption.
                if _ml_ranker is not None:
                    try:
                        import json as _json
                        import time as _time
                        from helpers.path_features import extract_path_features as _epf
                        _feats = _epf(path, cfg, module_name, manager, _ml_ranker._spir_hints)
                        _real_bbs = [n for n in path if n >= 0]
                        _pc_sig = sorted(str(c) for c in constraints)
                        _path_result["_ml_record"] = {
                            "ts": _time.time(),
                            "module": module_name,
                            "path_bb_len": len(_real_bbs),
                            "n_constraints": len(constraints),
                            "smt_time": round(_t_path, 6),
                            "violated": 0,
                            "features": [round(f, 6) for f in _feats],
                            "pc_sig": _pc_sig,
                        }
                    except Exception:
                        pass

                if is_feasible:
                    results.append(_path_result)

        finally:
            manager.curr_module = prev_curr_module
            if hasattr(manager, '_pc_ref'):
                manager._pc_ref = None
        return results

    def _execute_cfg_path(self, visitor, manager, path_state, module_name, cfg, path, modules_dict):
        """Execute a single CFG path: add edge constraints to pc and run assignment statements."""

        prev_bb_idx = None
        for bb_idx in path:
            if bb_idx == -1:
                prev_bb_idx = bb_idx
                continue
            if bb_idx == -2:
                # Exit node: handle trailing condition from previous condition BB
                if prev_bb_idx is not None and prev_bb_idx >= 0:
                    edge_data = cfg.graph.get_edge_data(prev_bb_idx, -2)
                    if edge_data:
                        self._assert_edge_condition(
                            edge_data, cfg, prev_bb_idx, path_state, manager)
                break

            # Add constraint from the incoming edge
            if prev_bb_idx is not None:
                edge_data = cfg.graph.get_edge_data(prev_bb_idx, bb_idx)
                if edge_data:
                    self._assert_edge_condition(
                        edge_data, cfg, prev_bb_idx, path_state, manager)

            # Execute statements in this BB (skip bare condition Expression nodes)
            basic_block = cfg.basic_block_list[bb_idx]
            for stmt in basic_block:
                if isinstance(stmt, ps_ast.Expression):
                    continue
                manager._pc_ref = path_state.pc
                try:
                    visitor.visit_stmt(manager, path_state, stmt, modules_dict, 1)
                finally:
                    manager._pc_ref = None

            prev_bb_idx = bb_idx

        # End-of-path NBA commit, then re-evaluate every continuous assign whose
        # RHS depends on a signal that was written during the path (paper §4.4).
        path_state.flush_pending_nba(module_name, manager)
        evaluate_dirty_comb(path_state, module_name, manager)

    @staticmethod
    def _to_bool(z3_expr):
        """Coerce a Z3 expression to BoolRef. BitVec values become (val != 0)."""
        from z3 import BoolRef, BitVecRef, BitVecVal, ArithRef, IntVal
        if isinstance(z3_expr, BoolRef):
            return z3_expr
        if isinstance(z3_expr, BitVecRef):
            return z3_expr != BitVecVal(0, z3_expr.size())
        if isinstance(z3_expr, ArithRef):
            return z3_expr != IntVal(0)
        return z3_expr != 0

    def _assert_edge_condition(self, edge_data, cfg, source_bb_idx, path_state, manager):
        """Add a Z3 constraint to path_state.pc based on a CFG edge condition."""
        import z3
        from z3 import Not, Or, And
        from helpers.rvalue_to_z3 import semantic_expr_to_z3, case_statement_arm_matches_z3
        from engine.basic_block_visitor import CaseLabel, DefaultLabel

        cond = edge_data.get('condition')
        if cond is None:
            return

        if source_bb_idx < 0:
            return

        cond_expr_node = None

        # Exact guard node carried by CFG edge metadata.
        guard_node_idx = edge_data.get('guard_node_idx')
        if isinstance(guard_node_idx, int) and 0 <= guard_node_idx < len(cfg.all_nodes):
            candidate = cfg.all_nodes[guard_node_idx]
            if isinstance(candidate, ps_ast.Expression):
                cond_expr_node = candidate

        # Fallback: for older CFGs / missing metadata
        if cond_expr_node is None:
            source_bb = cfg.basic_block_list[source_bb_idx]
            for node in source_bb:
                if isinstance(node, ps_ast.Expression):
                    cond_expr_node = node
                    break

        if cond_expr_node is None:
            return

        module = manager.curr_module
        store = path_state.store.get(module, {})
        cond_z3 = semantic_expr_to_z3(cond_expr_node, store, module)
        if cond_z3 is None:
            return

        from z3 import BoolRef, BitVecRef, ArithRef
        if not isinstance(cond_z3, (BoolRef, BitVecRef, ArithRef)):
            return

        path_state.assertion_counter += 1
        tag = "cfg_p{}".format(path_state.assertion_counter)

        # Temp debug: map cfg_pN -> edge/source/condition for one module
        if manager.curr_module == "or1200_dpram_256x32":
            try:
                logger.debug(f"[CFG_ASSERT] {tag} src_bb={source_bb_idx} guard_idx={guard_node_idx} cond={cond} cond_z3={cond_z3}")
            except Exception:
                pass
        
        try:
            if cond == 'true':
                path_state.pc.assert_and_track(self._to_bool(cond_z3), tag)
            elif cond == 'false':
                path_state.pc.assert_and_track(Not(self._to_bool(cond_z3)), tag)
            elif isinstance(cond, CaseLabel):
                item_z3s = []
                case_kind = getattr(cond, "case_kind", "") or ""
                for item_expr in cond:
                    if isinstance(cond_z3, BitVecRef):
                        arm = case_statement_arm_matches_z3(
                            cond_z3, item_expr, store, module, case_kind
                        )
                        if arm is not None:
                            item_z3s.append(arm)
                            continue
                    item_z3 = semantic_expr_to_z3(item_expr, store, module)
                    if item_z3 is not None and isinstance(item_z3, (BoolRef, BitVecRef, ArithRef)):
                        if isinstance(cond_z3, BitVecRef) and isinstance(item_z3, BitVecRef):
                            if cond_z3.size() != item_z3.size():
                                tgt = max(cond_z3.size(), item_z3.size())
                                c = cond_z3 if cond_z3.size() == tgt else z3.ZeroExt(tgt - cond_z3.size(), cond_z3)
                                i = item_z3 if item_z3.size() == tgt else z3.ZeroExt(tgt - item_z3.size(), item_z3)
                                item_z3s.append(c == i)
                                continue
                        item_z3s.append(cond_z3 == item_z3)
                if item_z3s:
                    constraint = item_z3s[0] if len(item_z3s) == 1 else Or(*item_z3s)
                    path_state.pc.assert_and_track(constraint, tag)
            elif isinstance(cond, DefaultLabel):
                neg_z3s = []
                case_kind = getattr(cond, "case_kind", "") or ""
                for item_expr in cond.get('default_from', []):
                    if isinstance(cond_z3, BitVecRef):
                        arm = case_statement_arm_matches_z3(
                            cond_z3, item_expr, store, module, case_kind
                        )
                        if arm is not None:
                            neg_z3s.append(Not(arm))
                            continue
                    item_z3 = semantic_expr_to_z3(item_expr, store, module)
                    if item_z3 is not None and isinstance(item_z3, (BoolRef, BitVecRef, ArithRef)):
                        if isinstance(cond_z3, BitVecRef) and isinstance(item_z3, BitVecRef):
                            if cond_z3.size() != item_z3.size():
                                tgt = max(cond_z3.size(), item_z3.size())
                                c = cond_z3 if cond_z3.size() == tgt else z3.ZeroExt(tgt - cond_z3.size(), cond_z3)
                                i = item_z3 if item_z3.size() == tgt else z3.ZeroExt(tgt - item_z3.size(), item_z3)
                                neg_z3s.append(c != i)
                                continue
                        neg_z3s.append(cond_z3 != item_z3)
                    pass
                if neg_z3s:
                    path_state.pc.assert_and_track(And(*neg_z3s), tag)
        except Exception:
            pass

    @staticmethod
    def _format_source_range(sr) -> str:
        """Human-readable location for pyslang SourceRange or string."""
        if sr is None:
            return "<unknown>"
        if isinstance(sr, str):
            return sr
        try:
            start = getattr(sr, "start", None)
            if start is not None:
                line = getattr(start, "line", None)
                col = getattr(start, "column", None)
                buf = getattr(start, "buffer", None)
                path = ""
                if buf is not None:
                    path = getattr(buf, "name", None) or getattr(buf, "file", None) or ""
                    if path is not None and not isinstance(path, str):
                        path = str(path)
                if line is not None:
                    loc = f"{path}:{line}" if path else f"line {line}"
                    if col is not None:
                        loc += f":{col}"
                    return loc
                # Fallback: SourceLocation has buffer+offset (pyslang 7 has no .line/.column)
                offset = getattr(start, "offset", None)
                buf_id = getattr(buf, "id", None) if buf is not None else None
                if offset is not None:
                    return f"buf{buf_id}+{offset}" if buf_id is not None else f"offset {offset}"
                try:
                    loc_str = str(start)
                    if "object at 0x" not in loc_str:
                        return loc_str
                except Exception:
                    pass
        except Exception:
            pass
        try:
            s = str(sr)
            if "object at 0x" not in s:
                return s
        except Exception:
            pass
        return "<unknown location>"

    def _collect_assertions(self, ast, module_name, assertions_list):
        """Recursively walk a pyslang AST and collect SVA assertion nodes.

        Populates assertions_list with dicts containing:
          - 'node': the raw AST node
          - 'module': the module name the assertion belongs to
          - 'source': source location string for reporting
          - 'source_range': raw SourceRange when available (better diagnostics)
          - 'kind': 'immediate' or 'concurrent'
        The z3 expression ('z3_expr') is filled in later during symbolic evaluation.
        """
        if ast is None:
            return

        # Handle iterable containers (e.g., module members)
        if isinstance(ast, (list, tuple)):
            for item in ast:
                self._collect_assertions(item, module_name, assertions_list)
            return

        cname = ast.__class__.__name__ if hasattr(ast, '__class__') else ''

        # Skip procedural-scope immediate assertions: handled by _collect_procedural_assertions
        # which walks the semantic always-block statement trees. Collecting them here too
        # (via the syntax tree recursion) would produce duplicates.
        if cname in ('ImmediateAssertStatementSyntax', 'ImmediateAssertionStatementSyntax'):
            return

        # Module-level immediate assertion members: assert(expr) at module scope
        if cname in ('ImmediateAssertionMemberSyntax',
                      'ImmediateAssumeStatementSyntax', 'ImmediateCoverStatementSyntax'):
            sr = getattr(ast, "sourceRange", None)
            if callable(getattr(ast, "toString", None)) and sr is None:
                try:
                    sr = ast.toString()
                except Exception:
                    sr = None
            source = self._format_source_range(sr)
            assertions_list.append({
                'node': ast,
                'module': module_name,
                'source': source,
                'source_range': sr,
                'kind': 'immediate',
                'z3_expr': None,  # filled during explore_block or cross-module check
            })
            return

        # Concurrent assertions are collected via the semantic walk in
        # _collect_concurrent_assertions_semantic; skip here to avoid duplicates.
        if cname in ('AssertPropertyStatementSyntax', 'ConcurrentAssertionMemberSyntax',
                      'AssumePropertyStatementSyntax', 'CoverPropertyStatementSyntax',
                      'ExpectPropertyStatementSyntax'):
            return

        # Recurse into known container types
        if isinstance(ast, ps_stx.ModuleDeclarationSyntax):
            for mem in ast.members:
                self._collect_assertions(mem, module_name, assertions_list)
            return

        if hasattr(ast, 'statement'):
            self._collect_assertions(getattr(ast, 'statement'), module_name, assertions_list)
        if hasattr(ast, 'items'):
            items = getattr(ast, 'items')
            if hasattr(items, '__iter__'):
                for item in items:
                    self._collect_assertions(item, module_name, assertions_list)
        if hasattr(ast, 'members'):
            members = getattr(ast, 'members')
            if hasattr(members, '__iter__') and not isinstance(ast, ps_stx.ModuleDeclarationSyntax):
                for mem in members:
                    self._collect_assertions(mem, module_name, assertions_list)
        if hasattr(ast, 'body'):
            self._collect_assertions(getattr(ast, 'body'), module_name, assertions_list)

    def _collect_procedural_assertions(self, always_blocks, module_name, assertions_list):
        """Walk the semantic statement trees of always blocks to find immediate assertions.

        PySlang represents ``assert(expr)`` inside procedural blocks as
        ``ImmediateAssertionStatement`` (StatementKind.ImmediateAssertion).
        The module-level syntax walker in ``_collect_assertions`` misses these
        because they live inside procedural block bodies, not at module scope.
        """
        found = []

        def _visitor(node):
            if getattr(node, 'kind', None) == ps_ast.StatementKind.ImmediateAssertion:
                cond = getattr(node, 'cond', None)
                source_range = getattr(node, 'sourceRange', None)
                source = ExecutionEngine._format_source_range(source_range)
                found.append({
                    'node': node,
                    'module': module_name,
                    'source': source,
                    'source_range': source_range,
                    'kind': 'immediate',
                    'cond_expr': cond,
                    'z3_expr': None,
                })

        for ab in always_blocks:
            ab_body = getattr(ab, 'body', getattr(ab, 'statement', None))
            if ab_body is not None:
                ab_body.visit(_visitor)

        assertions_list.extend(found)

    def _collect_concurrent_assertions_semantic(self, module_body, module_name, assertions_list):
        """T-11: Walk the semantic module body to collect concurrent SVA assertions.

        Extracts temporal structure (|-> / |=>) so that delay-0 overlapping
        implications can be checked via Z3 in _check_assertions_on_path.

        Populates assertions_list with entries containing:
          'temporal_info': dict with keys operator, delay, ant_semantic_expr,
                           con_semantic_expr, ant_delay, con_delay
        """
        if module_body is None or not callable(getattr(module_body, 'visit', None)):
            return
        found = []

        def _visitor(node):
            if str(getattr(node, 'kind', '')) != 'StatementKind.ConcurrentAssertion':
                return
            try:
                sr = getattr(node, 'sourceRange', None)
                source = ExecutionEngine._format_source_range(sr)
                prop_spec = node.propertySpec           # ClockingAssertionExpr
                inner = prop_spec.expr

                # T-09: pure boolean concurrent assertion — no |-> operator
                kind_str = str(getattr(inner, 'kind', ''))
                if kind_str == 'AssertionExprKind.Simple':
                    expr = getattr(inner, 'expr', None)
                    if expr is not None:
                        found.append({
                            'node': node, 'module': module_name, 'source': source,
                            'source_range': sr, 'kind': 'concurrent', 'z3_expr': None,
                            'temporal_info': {
                                'operator': 'boolean',
                                'delay': 0,
                                'ant_semantic_expr': None,
                                'con_semantic_expr': expr,
                            },
                        })
                    else:
                        found.append({
                            'node': node, 'module': module_name, 'source': source,
                            'source_range': sr, 'kind': 'concurrent', 'z3_expr': None,
                            'skip_reason': "SimpleAssertionExpr has no inner expr",
                        })
                    return

                op = str(inner.op)
                if 'NonOverlappedImplication' in op:
                    operator = 'non_overlapping'
                    base_delay = 1
                elif 'OverlappedImplication' in op:
                    operator = 'overlapping'
                    base_delay = 0
                else:
                    # Unsupported operator — fall through to skip
                    found.append({
                        'node': node, 'module': module_name, 'source': source,
                        'source_range': sr, 'kind': 'concurrent', 'z3_expr': None,
                        'skip_reason': f"unsupported temporal operator: {op}",
                    })
                    return

                left_info  = ExecutionEngine._parse_assertion_expr_side(inner.left)
                right_info = ExecutionEngine._parse_assertion_expr_side(inner.right)

                if left_info is None or right_info is None:
                    # Report the specific unsupported AssertionExprKind to aid debugging
                    failed = []
                    if left_info is None:
                        lk = str(getattr(inner.left, 'kind', 'unknown'))
                        failed.append(f"antecedent ({lk})")
                    if right_info is None:
                        rk = str(getattr(inner.right, 'kind', 'unknown'))
                        failed.append(f"consequent ({rk})")
                    found.append({
                        'node': node, 'module': module_name, 'source': source,
                        'source_range': sr, 'kind': 'concurrent', 'z3_expr': None,
                        'skip_reason': (
                            f"unsupported sequence expression in {', '.join(failed)}; "
                            "only Simple expressions and ##N/##[m:n] SequenceConcat are supported"
                        ),
                    })
                    return

                ant_exprs, ant_extra_delay = left_info
                con_exprs, con_extra_delay = right_info
                total_delay = base_delay + ant_extra_delay + con_extra_delay

                found.append({
                    'node': node,
                    'module': module_name,
                    'source': source,
                    'source_range': sr,
                    'kind': 'concurrent',
                    'z3_expr': None,    # evaluated per-path in _check_assertions_on_path
                    'temporal_info': {
                        'operator': operator,
                        'delay': total_delay,
                        # List form (supports multi-expression AND for ##0 chains)
                        'ant_semantic_exprs': ant_exprs,
                        'con_semantic_exprs': con_exprs,
                        # Backward-compat single-expr aliases (first element)
                        'ant_semantic_expr': ant_exprs[0] if ant_exprs else None,
                        'con_semantic_expr': con_exprs[0] if con_exprs else None,
                    },
                })
            except Exception as exc:
                sr = getattr(node, 'sourceRange', None)
                found.append({
                    'node': node, 'module': module_name,
                    'source': ExecutionEngine._format_source_range(sr),
                    'source_range': sr, 'kind': 'concurrent', 'z3_expr': None,
                    'skip_reason': f"temporal parse error: {exc}",
                })

        module_body.visit(_visitor)
        assertions_list.extend(found)

    @staticmethod
    def _parse_assertion_expr_side(assertion_expr):
        """Extract (list_of_semantic_exprs, delay) from a SimpleAssertionExpr or SequenceConcatExpr.

        Returns ([expr, ...], delay) or None if the pattern is unsupported.
        All expressions in the list must hold at the same 'delay' cycles after the trigger.
        delay is the ##N cumulative cycle delay (0 = same clock cycle as antecedent).

        ##[m:n] range delays: d_min is used as the conservative minimum check point.
          - ##[0:n]: delay=0 → fully evaluable at current cycle
          - ##[m:n] m>0: delay=m → deferred to bounded unrolling

        Multi-element SequenceConcat (##0 chains): all conditions at the same cycle are
        collected as a list to be AND-ed in _build_temporal_z3.  Once cumulative delay
        exceeds 0, only the final element's expressions are retained (cross-cycle check
        needs multi-cycle unrolling; delay>0 causes _build_temporal_z3 to return None).
        """
        kind_str = str(getattr(assertion_expr, 'kind', ''))
        if kind_str == 'AssertionExprKind.Simple':
            expr = getattr(assertion_expr, 'expr', None)
            return ([expr], 0) if expr is not None else None
        if kind_str == 'AssertionExprKind.SequenceConcat':
            elements = getattr(assertion_expr, 'elements', [])
            if not elements:
                return None
            total_delay = 0
            collected: list = []
            for el in elements:
                delay_range = getattr(el, 'delay', None)
                if delay_range is None:
                    return None
                try:
                    d_min = int(delay_range.min)
                except Exception:
                    return None
                inner_obj = getattr(el, 'sequence', None) or getattr(el, 'expr', None)
                if inner_obj is None:
                    return None
                inner_info = ExecutionEngine._parse_assertion_expr_side(inner_obj)
                if inner_info is None:
                    return None
                inner_exprs, inner_delay = inner_info
                total_delay += d_min + inner_delay
                if total_delay == 0:
                    # Still within the same clock cycle — collect for AND
                    collected.extend(inner_exprs)
                else:
                    # Crossed into a later cycle; track only the latest expressions
                    collected = inner_exprs
            return (collected, total_delay) if collected else None
        return None  # Unsupported AssertionExprKind

    def _build_temporal_z3(self, temporal_info, all_stores, module_name):
        """T-11: Build Z3 implication for a temporal SVA assertion against all_stores.

        Only delay-0 overlapping implications (|-> without ##N) are evaluated;
        returns None for delays > 0 (needs bounded multi-cycle unrolling).
        """
        from helpers.rvalue_to_z3 import semantic_expr_to_z3
        from z3 import Implies, BitVecVal, is_bool, is_bv

        delay = temporal_info.get('delay', 0)
        if delay > 0:
            return None   # Would need per-cycle stores from N cycles ahead

        operator = temporal_info.get('operator', '')

        # Build a per-module store from all_stores (keyed "module.signal")
        prefix = f"{module_name}."
        store = {}
        for k, v in all_stores.items():
            if k.startswith(prefix):
                store[k[len(prefix):]] = v

        def _to_bool(z3e):
            if is_bool(z3e):
                return z3e
            try:
                return z3e != BitVecVal(0, z3e.size())
            except Exception:
                return z3e

        def _exprs_to_z3_and(semantic_exprs):
            """Convert a list of semantic exprs to a single Z3 bool (AND of all)."""
            from z3 import And
            z3_list = []
            for e in semantic_exprs:
                if e is None:
                    continue
                try:
                    z = semantic_expr_to_z3(e, store, module_name)
                    if z is not None:
                        z3_list.append(_to_bool(z))
                except Exception:
                    pass
            if not z3_list:
                return None
            return z3_list[0] if len(z3_list) == 1 else And(*z3_list)

        # T-09: pure boolean concurrent assertion — evaluate con_exprs directly
        if operator == 'boolean':
            con_exprs = temporal_info.get('con_semantic_exprs') or (
                [temporal_info['con_semantic_expr']]
                if temporal_info.get('con_semantic_expr') is not None else []
            )
            return _exprs_to_z3_and(con_exprs)

        # T-11: implication — use list form if available, fall back to single expr
        ant_exprs = temporal_info.get('ant_semantic_exprs') or (
            [temporal_info['ant_semantic_expr']]
            if temporal_info.get('ant_semantic_expr') is not None else []
        )
        con_exprs = temporal_info.get('con_semantic_exprs') or (
            [temporal_info['con_semantic_expr']]
            if temporal_info.get('con_semantic_expr') is not None else []
        )
        if not ant_exprs or not con_exprs:
            return None

        ant_z3 = _exprs_to_z3_and(ant_exprs)
        con_z3 = _exprs_to_z3_and(con_exprs)
        if ant_z3 is None or con_z3 is None:
            return None

        try:
            return Implies(ant_z3, con_z3)
        except Exception:
            return None

    def _eval_assertion_expr(self, assertion_info, visitor, manager, state, modules_dict):
        """Attempt to evaluate the assertion node's condition/expression into a Z3 expression.

        For immediate assertions: tries to locate the expression node and converts
        it to Z3 via the visitor.

        For T-11 temporal concurrent assertions: temporal_info is already populated
        by _collect_concurrent_assertions_semantic; mark delay>0 as skipped here.
        Delay-0 (overlapping |->) is evaluated per-path in _check_assertions_on_path.
        """
        # T-11: temporal concurrent assertions have pre-parsed temporal_info
        if assertion_info.get('kind') == 'concurrent' and 'temporal_info' in assertion_info:
            delay = assertion_info['temporal_info'].get('delay', 0)
            if delay == 0:
                # Delay-0: will be evaluated against all_stores in _check_assertions_on_path.
                # Mark with sentinel so valid_assertions includes this entry.
                assertion_info['_temporal_pending'] = True
                return
            else:
                assertion_info['skip_reason'] = (
                    f"temporal delay={delay} cycle(s) requires bounded unrolling; "
                    f"run with --cycles {delay + 1} (T-11 multi-cycle support pending)"
                )
                return

        # Concurrent assertions without temporal_info (already have a skip_reason set
        # by _collect_concurrent_assertions_semantic) — nothing more to do here.
        if assertion_info.get('kind') == 'concurrent' and assertion_info.get('skip_reason'):
            return

        node = assertion_info['node']
        expr_node = assertion_info.get('cond_expr')

        if expr_node is None:
            for attr in ('cond', 'expr', 'condition', 'expression'):
                if hasattr(node, attr):
                    expr_node = getattr(node, attr)
                    if expr_node is not None:
                        break

        # For nodes that wrap a statement containing the assertion
        if expr_node is None and hasattr(node, 'statement'):
            stmt = node.statement
            for attr in ('cond', 'expr', 'condition', 'expression'):
                if hasattr(stmt, attr):
                    expr_node = getattr(stmt, attr)
                    if expr_node is not None:
                        break

        if expr_node is None:
            assertion_info['skip_reason'] = (
                f"could not locate assertion expression in AST node "
                f"(kind={assertion_info.get('kind','?')})"
            )
            return

        try:
            visitor.visit_expr(manager, state, expr_node)
            z3_expr = visitor.expr_to_z3(manager, state, expr_node)
            if z3_expr is not None:
                assertion_info['z3_expr'] = z3_expr
            else:
                assertion_info['skip_reason'] = "expr_to_z3 returned None (unsupported expression type)"
        except Exception as e:
            assertion_info['skip_reason'] = f"Z3 conversion raised exception: {e}"
            logger.warning(
                "Assertion Z3 eval failed module=%s source=%s: %s",
                assertion_info.get("module"),
                assertion_info.get("source"),
                e,
            )

    def _vars_in_pcs(self, pc_list):
        """Return set of variable names (str) appearing in the given list of Z3 constraints."""
        out = set()
        for c in pc_list:
            try:
                for v in z3util.get_vars(c):
                    out.add(str(v))
            except Exception:
                pass
        return out

    def merge_block_results(self, block_result_lists: List[list], module_name: str = "",
                            manager=None):
        """Piecewise composition merge step (Paper §3.3, §4.3).

        Combines path fragments from always blocks via SMT while preserving completeness.

        Pipeline:
        1. Partition blocks into connected components (union-find on shared variables)
        2. Within each component: ReplayableMergeResults streams DFSMergeIterator (not materialized)
        3. Across components: LazyProduct nests iteration (lazy Cartesian product)

        Returns a LazyProduct, ReplayableMergeResults, or plain list (all iterable); merge
        is not materialized until consumers iterate (DFS streaming)."""
        if not block_result_lists:
            return [{"pc": [], "store": {}}]

        # Replace empty block lists with the trivial single-path.  An empty block list
        # means "no assignments and no PC constraints" — equivalent to a block that does
        # nothing.  Without this fix, LazyProduct([[], other]) yields nothing, which
        # prevents any cross-module or assertion-checking DFS from running.
        block_result_lists = [
            bl if bl else [{"pc": [], "store": {}}]
            for bl in block_result_lists
        ]

        groups = partition_blocks(block_result_lists)
        n_groups = len(groups)

        component_results: List = []
        for group_idx, block_indices in enumerate(groups):
            group_block_lists = [block_result_lists[i] for i in block_indices]

            if len(group_block_lists) == 1:
                component_results.append(group_block_lists[0])
            else:
                component_results.append(
                    ReplayableMergeResults(
                        block_result_lists=group_block_lists,
                        module_name=f"{module_name}_g{group_idx}",
                        manager=manager,
                    )
                )
        
        if n_groups == 1:
            return component_results[0]

        return LazyProduct(
            component_results,
            manager=manager,
            solver_timeout_ms=10000,
        )

    @staticmethod
    def _build_ite_cycle_store(
        paths: list,
        reg_decls: set,
    ) -> dict:
        """Build a symbolic store for cycle N+1 that encodes ALL cycle-N end states.

        Instead of picking only the first merged path (the pre-fix behaviour),
        we fold every collected path into an ITE (If-Then-Else) chain for each
        register signal:

            reg = ITE(pc_0, val_0, ITE(pc_1, val_1, … val_last))

        This means cycle N+1 starts with a register expression that the Z3
        solver can satisfy for ANY of the cycle-N reachable values, preserving
        cross-cycle reachability.

        Non-register signals (input wires) are not included; advance_cycle
        will give them fresh unconstrained symbols as usual.

        Parameters
        ----------
        paths : list[dict]
            Materialised subset of cycle-N merged results, each a
            ``{"pc": [ExprRef, ...], "store": {signal: ExprRef}}`` dict.
        reg_decls : set[str]
            Signal names that are registers (hold state between cycles).

        Returns
        -------
        dict  — combined store for registers only; non-registers are absent so
                advance_cycle generates fresh symbols for them.
        """
        from z3 import And, If, BoolVal

        if not paths:
            return {}
        if len(paths) == 1:
            # Single path: carry its store, filtered to registers only.
            return {sig: val for sig, val in paths[0]["store"].items() if sig in reg_decls}

        # Start with the last path as the unconditional else-branch.
        combined: dict = {
            sig: val
            for sig, val in paths[-1]["store"].items()
            if sig in reg_decls
        }

        # Fold remaining paths right-to-left so path[0] is the outermost ITE.
        for path_result in reversed(paths[:-1]):
            pc: list = path_result["pc"]
            path_store: dict = path_result["store"]

            if not pc:
                # Path with an empty path condition is unconditionally reachable;
                # promote its values as the new base and continue.
                for sig in combined:
                    if sig in path_store:
                        combined[sig] = path_store[sig]
                continue

            try:
                cond = And(*pc) if len(pc) > 1 else pc[0]
            except Exception:
                continue  # Malformed PC; skip this path conservatively.

            for sig in list(combined):
                path_val = path_store.get(sig)
                if path_val is None:
                    continue
                current_val = combined[sig]
                # Skip building an ITE when both branches are provably equal
                # (avoids unnecessary formula growth).
                if str(path_val) == str(current_val):
                    continue
                try:
                    combined[sig] = If(cond, path_val, current_val)
                except Exception:
                    pass  # Type mismatch — keep current_val unchanged.

        return combined

    def execute_sv(
        self,
        visitor,
        modules,
        manager: Optional[ExecutionManager],
        num_cycles: int,
        *,
        max_cross_module_paths: Optional[int] = None,
        taint_sources: Optional[List[tuple]] = None,
        taint_sinks: Optional[List[tuple]] = None,
        taint_graph_output: Optional[str] = None,
        seed_inputs: Optional[dict] = None,
    ) -> None:
        """Main entry point for PySlang execution
        Drives symbolic execution for SystemVerilog designs."""
        gc.collect()
        logger.info(f"Executing for {num_cycles} clock cycle(s)")
        self.module_depth += 1
        state: SymbolicState = SymbolicState()

        state.pending_nba = {}

        if manager is not None:
            # Only manager=None is supported: we build modules_dict, cfgs_by_module, etc. here.
            raise ValueError("execute_sv requires manager=None; the engine creates the manager internally.")
        manager = ExecutionManager()
        if hasattr(self, "cache"):
            manager.cache = self.cache
        # T-08: attach solver backend from engine (set by main.py --solver)
        if hasattr(self, "solver_backend"):
            manager.solver_backend = self.solver_backend
        else:
            from .solver_backend import get_backend
            manager.solver_backend = get_backend()
        manager.sv = True
        manager.max_cross_module_paths = max_cross_module_paths
        manager.cross_module_stopped_reason = ""
        # Store manager ref so main.py timeout handler can access stats
        self._last_manager = manager
        # T-17: historical per-module stats for C-class features
        manager._ml_stats = {}
        manager._cfg_count_for_module = {}
        # Initialize Quick-Union for query slicing (Paper §4.2.2)
        from .query_slicing import QuickUnion
        manager.qu_path = QuickUnion()
        manager.qu_merge = QuickUnion()

        modules_dict = {}
        cfgs_by_module = {}
        always_blocks_by_module = {}

        all_instances = []
        for top in modules:
            self.collect_all_instances(top, all_instances)

        for instance in all_instances:
            instance_name = instance.hierarchicalPath  # T-13: use full hierarchical path
            body = getattr(instance, 'body', getattr(instance, 'instanceBody', None))

            modules_dict[instance_name] = instance
            manager.names_list.append(instance_name)
            manager.seen_mod[instance_name] = {}
            cfgs_by_module[instance_name] = []

            probe = CFG()
            probe.get_always_sv(body)
            always_blocks_by_module[instance_name] = (
                list(probe.always_blocks) + list(probe.always_comb_blocks)
            )

            for ab in probe.always_blocks:
                ab_body = getattr(ab, 'body', getattr(ab, 'statement', None))
                c = CFG()
                c._instance_body = probe._instance_body
                c.module_name = instance_name
                c.is_combinational = False
                c.build_cfg(ab_body)
                cfgs_by_module[instance_name].append(c)

            for ab in probe.always_comb_blocks:
                ab_body = getattr(ab, 'body', getattr(ab, 'statement', None))
                c = CFG()
                c._instance_body = probe._instance_body
                c.module_name = instance_name
                c.is_combinational = True
                c.build_cfg(ab_body)
                cfgs_by_module[instance_name].append(c)

            # Copy decls/comb from probe to the first CFG so downstream
            # base_store initialisation picks them up.
            if cfgs_by_module[instance_name]:
                cfgs_by_module[instance_name][0].decls = probe.decls
                cfgs_by_module[instance_name][0].comb = probe.comb
            # T-17: track number of CFGs per module for d2_piecewise_count feature
            manager._cfg_count_for_module[instance_name] = len(cfgs_by_module[instance_name])

            state.store[instance_name] = {}
            manager.dependencies[instance_name] = {}
            manager.intermodule_dependencies[instance_name] = {}
            manager.cond_assigns[instance_name] = {}

        # Populate manager.reg_decls: visit always_ff block bodies to find all
        # signals that are targets of nonblocking assignments (<=).  These are
        # the registers that advance_cycle must carry forward between cycles.
        for instance_name, ab_list in always_blocks_by_module.items():
            for ab in ab_list:
                timed_stmt = getattr(ab, 'body', getattr(ab, 'statement', None))
                if timed_stmt is None:
                    continue
                inner = getattr(timed_stmt, 'stmt', timed_stmt)
                try:
                    def _nba_visitor(node, _rd=manager.reg_decls):
                        if getattr(node, 'isNonBlocking', False):
                            lhs_sym = getattr(getattr(node, 'left', None), 'symbol', None)
                            if lhs_sym is not None:
                                _rd.add(lhs_sym.name)
                    inner.visit(_nba_visitor)
                except Exception:
                    pass
        logger.debug("  reg_decls populated: %d register(s): %s",
                     len(manager.reg_decls), sorted(manager.reg_decls))

        # Collect signal widths from pyslang semantic symbols (type.bitWidth).
        # Used by advance_cycle to create correctly-sized fresh BitVecs for
        # input wires at cycle boundaries instead of unconditionally using 32.
        import pyslang.ast as ps_ast_local
        manager.signal_widths = {}
        for instance in all_instances:
            inst_name = instance.hierarchicalPath  # T-13: consistent with instance_name above
            widths = {}
            def _width_visitor(sym, _inst=inst_name, _w=widths):
                kind = getattr(sym, 'kind', None)
                if kind in (ps_ast_local.SymbolKind.Variable,
                            ps_ast_local.SymbolKind.Port,
                            ps_ast_local.SymbolKind.Net):
                    name = getattr(sym, 'name', None)
                    typ  = getattr(sym, 'type', None)
                    bw   = getattr(typ, 'bitWidth', None) if typ else None
                    if name and bw:
                        _w[name] = int(bw)
            instance.visit(_width_visitor)
            manager.signal_widths[inst_name] = widths
            logger.debug(
                "  signal_widths[%s]: %d signal(s) scanned", inst_name, len(widths)
            )

        manager.debug = self.debug

        if len(all_instances) > 1:
            self.populate_seen_mod(manager)
        else:
            manager.opt_1 = False
        manager.modules = modules_dict

        if self.debug:
            manager.debug = True
        # NOTE: assertions_always_intersect() was removed - it depended on PyVerilog functions
        # This function call has been commented out. If assertion intersection logic is needed,
        # it should be reimplemented using PySlang AST types.
        # self.assertions_always_intersect(manager) # Where is this function defined?

        manager.seen = {}
        for name in manager.names_list:
            manager.seen[name] = []
        manager.curr_module = manager.names_list[0]

        keys = list(cfgs_by_module.keys())
        if not keys or not manager.names_list:
            logger.warning("No modules or no CFGs; skipping path exploration.")
            self.module_depth -= 1
            return

        first_module = modules_dict[manager.names_list[0]] if manager.names_list else None

        # --- Piecewise composition (sole execution mode) ---
        manager.prev_store = state.store
        logger.info("Phase: init_state")
        init_state(state, manager.prev_store, first_module, visitor)
        for module_name in manager.names_list:
            manager.curr_module = module_name
            visitor.dfs(modules_dict[module_name])
        logger.info(f"Phase: hierarchy traversal — {len(manager.names_list)} module(s)")
        base_store = {}
        # --- always_comb look-up table (Paper §4.4) ---
        # On first pass, evaluate decls and comb nodes; store results in a look-up
        # table so they can be reused at end of cycle without re-walking the AST.
        comb_lookup = {}  # module_name -> snapshot of combinational logic results
        for module_name in keys:
            manager.curr_module = module_name
            for c in cfgs_by_module[module_name]:
                for node in c.decls:
                    visitor.dfs(node)
                    if hasattr(node, 'name') and node.name not in state.store[module_name]:
                        state.store[module_name][node.name] = node.name
                for node in c.comb:
                    visitor.dfs(node)
            base_store[module_name] = state.snapshot(module_name)
            comb_lookup[module_name] = state.snapshot(module_name)

        logger.info(f"Phase: base_store — {len(keys)} module(s)")

        # --- Continuous-assign dependency map (paper §4.4) ---
        # Per module: list of ContinuousAssign nodes, {idx→lhs}, {rhs_signal→[idx,…]}.
        # Writes consult comb_deps to OR dirty bits; evaluate_dirty_comb drains them
        # at end of each path.
        # TODO Param look at this section down to line # 746
        manager.comb_assigns = {}
        manager.comb_lhs = {}
        manager.comb_deps = {}
        for module_name in keys:
            cfgs = cfgs_by_module[module_name]
            comb_nodes = cfgs[0].comb if cfgs else []
            assigns, lhs, deps = build_comb_metadata(comb_nodes)
            manager.comb_assigns[module_name] = assigns
            manager.comb_lhs[module_name] = lhs
            manager.comb_deps[module_name] = deps
        total_ca = sum(len(v) for v in manager.comb_assigns.values())
        if total_ca > 0:
            logger.debug(
                f"  continuous-assign dep map: {total_ca} CAs across {len(keys)} module(s)"
            )

        # One-shot: evaluate every CA against each module's base_store so path
        # starts inherit CA outputs baked in. Without this, each path would have
        # to re-evaluate every CA itself (paths × CAs Z3 builds per module).
        from types import SimpleNamespace
        for module_name in keys:
            n_ca = len(manager.comb_assigns[module_name])
            if n_ca == 0:
                continue
            seed = SimpleNamespace(
                store={module_name: base_store[module_name]},
                dirty={module_name: (1 << n_ca) - 1}, # Marks all CAs as dirty so they get evaluated
            )
            evaluate_dirty_comb(seed, module_name, manager)

        # Count sequential vs combinational CFGs for reporting
        n_seq = sum(1 for m in keys for c in cfgs_by_module[m] if not c.is_combinational)
        n_comb = sum(1 for m in keys for c in cfgs_by_module[m] if c.is_combinational)
        if n_comb > 0:
            logger.debug(f"  always_comb optimization: {n_comb} combinational CFGs, {n_seq} sequential CFGs")
            logger.debug(f"  Look-up table built for {len(comb_lookup)} module(s)")

        # --- Phase: Collect SVA assertions from all modules ---
        logger.info("Phase: collecting SVA assertions")
        manager.assertions = []
        for module_name in manager.names_list:
            # 1) Module-level syntax walk (concurrent assertions, SVA properties)
            module_sym = modules_dict.get(module_name, None)
            if module_sym is None:
                base_name = module_name.rsplit('_', 1)[0] if '_' in module_name else module_name
                module_sym = modules_dict.get(base_name, None)
            if module_sym is not None:
                body = getattr(module_sym, 'body',
                               getattr(module_sym, 'instanceBody', None))
                module_ast = None
                if body is not None:
                    module_ast = getattr(body, 'syntax', None)
                if module_ast is None:
                    module_ast = getattr(module_sym, 'syntax', module_sym)
                # 1a) Syntax walk — immediate assertions at module scope
                self._collect_assertions(module_ast, module_name, manager.assertions)
                # 1b) T-11: semantic walk — concurrent temporal assertions
                self._collect_concurrent_assertions_semantic(
                    body, module_name, manager.assertions)
            # 2) Procedural-block walk (immediate assertions inside always blocks)
            ab_list = always_blocks_by_module.get(module_name, [])
            if ab_list:
                self._collect_procedural_assertions(ab_list, module_name, manager.assertions)

        for assertion_info in manager.assertions:
            amod = assertion_info['module']
            manager.curr_module = amod
            self._eval_assertion_expr(assertion_info, visitor, manager, state, modules_dict)
        n_total = len(manager.assertions)
        n_with_z3 = sum(1 for a in manager.assertions
                        if a.get('z3_expr') is not None or a.get('_temporal_pending'))
        n_skipped = n_total - n_with_z3
        n_immediate = sum(1 for a in manager.assertions if a.get('kind') == 'immediate')
        n_concurrent = n_total - n_immediate
        logger.info(
            f"  Found {n_total} assertion(s) ({n_immediate} immediate, {n_concurrent} concurrent): "
            f"{n_with_z3} will be verified, {n_skipped} SKIPPED (no Z3 expression)"
        )
        if n_skipped > 0:
            logger.warning(
                "  WARNING: %d assertion(s) could not be converted to Z3 and will NOT be checked. "
                "A 'no violations' result does NOT mean these assertions hold.",
                n_skipped,
            )
            for a in manager.assertions:
                if a.get('z3_expr') is None:
                    logger.warning(
                        "    SKIPPED  [%s] module=%s  source=%s  reason: %s",
                        a.get('kind', '?'),
                        a.get('module', '?'),
                        a.get('source', '<unknown>'),
                        a.get('skip_reason', 'unknown'),
                    )

        logger.info("Phase: explore_block (multi-cycle: %s cycle(s))", num_cycles)

        # per_cycle_results[cycle_idx][module_name] = merged result for that module/cycle
        per_cycle_results = []

        # The store that carries register state forward between cycles
        cycle_store = {module_name: dict(base_store[module_name]) for module_name in keys}

        # T-20: propagate initial port connections before taint injection so that
        # injection wins over any string placeholders propagated from parent stores.
        self._propagate_port_connections(all_instances, cycle_store)

        # --- IFT: inject taint symbols into source signals ---
        # Each source is (module_name, signal_name, label).  We overwrite the
        # signal's initial value in cycle_store with a TAINT_<label>_<signal>
        # BitVec so that z3util.get_vars() can detect flows at path endpoints.
        manager.taint_sources = taint_sources or []
        manager.taint_sinks = taint_sinks or []
        manager.taint_graph_output = taint_graph_output
        manager.taint_violation = False
        _injected_taint_vars: set = set()
        if manager.taint_sources:
            from helpers.utils import make_taint_symbol
            logger.info("Phase: IFT taint injection (%d source(s))", len(manager.taint_sources))
            for src_mod, src_sig, src_label in manager.taint_sources:
                # Support exact match OR suffix match (e.g. 'ks' matches 'ift_cross_module.ks')
                if src_mod:
                    target_mods = [
                        k for k in keys
                        if k == src_mod or k.endswith('.' + src_mod)
                    ]
                else:
                    target_mods = list(keys)
                for mod in target_mods:
                    if mod not in cycle_store:
                        continue
                    width = manager.signal_widths.get(mod, {}).get(src_sig, 32)
                    tsym = make_taint_symbol(src_sig, src_label, width)
                    cycle_store[mod][src_sig] = tsym
                    base_store[mod][src_sig] = tsym
                    _injected_taint_vars.add(str(tsym))
                    logger.info(
                        "  IFT: injected taint '%s' → %s.%s  (width=%d, sym=%s)",
                        src_label, mod, src_sig, width, tsym,
                    )
            if not _injected_taint_vars:
                logger.warning(
                    "  IFT: none of the specified source signals were found in "
                    "any module's store — check --taint-source spelling"
                )
        manager._taint_var_names = _injected_taint_vars

        for cycle_idx in range(int(num_cycles)):
            logger.info("--- Cycle %d/%s ---", cycle_idx + 1, num_cycles)
            # DEBUG if cycle is advancing correctly
            for module_name in keys:
                sample = list(cycle_store[module_name].items())[:3]
                logger.debug("  cycle_store sample for %s: %s", module_name, sample)
            # DEBUG if cycle is advancing correctly

            # T-18: apply FuzzSym seed patches (concrete BitVecVal overrides) for this cycle
            if seed_inputs and cycle_idx in seed_inputs:
                for _seed_mod, _seed_sigs in seed_inputs[cycle_idx].items():
                    _matched = [k for k in keys if k == _seed_mod or k.endswith('.' + _seed_mod)]
                    if not _matched:
                        _matched = [_seed_mod] if _seed_mod in cycle_store else []
                    for _mod in _matched:
                        if _mod in cycle_store:
                            cycle_store[_mod].update(_seed_sigs)
                            logger.info(
                                "[T-18] Seed applied: cycle=%d module=%s signals=%d",
                                cycle_idx, _mod, len(_seed_sigs),
                            )

            block_results = {}
            for module_name in keys:
                # Build the state template for this cycle from the carried-forward store
                state_template = state.fresh_for_block(module_name, cycle_store[module_name])
                cfgs = list(cfgs_by_module[module_name])
                cfgs.sort(key=lambda c: (1 if getattr(c, "is_combinational", False) else 0,))
                from .parallel_exploration import parallel_explore_blocks
                block_results[module_name] = parallel_explore_blocks(
                    self, visitor, manager, state_template, module_name, cfgs, modules_dict
                )
                # T-17: write ML records collected in workers (or same process) to log
                _ml_ranker_ref = getattr(self, "_ml_ranker", None)
                if _ml_ranker_ref is not None:
                    _design = getattr(self, "_ml_design_name", "")
                    for _cfg_results in block_results[module_name]:
                        for _path_res in _cfg_results:
                            _rec = _path_res.pop("_ml_record", None)
                            if _rec is not None:
                                _rec["design"] = _design
                                _rec["cycle"] = cycle_idx
                                _ml_ranker_ref._write_prebuilt_record(_rec)

            logger.info("Phase: merge_block_results (cycle %d)", cycle_idx + 1)
            merged_this_cycle = {}
            for idx, module_name in enumerate(keys):
                n_blocks = len(block_results[module_name])
                merged_this_cycle[module_name] = self.merge_block_results(
                    block_results[module_name], module_name, manager=manager
                )
                merged = merged_this_cycle[module_name]
                logger.debug(
                    "  merge %s (%d/%d): %d blocks",
                    module_name, idx + 1, len(keys), n_blocks
                )

            per_cycle_results.append(merged_this_cycle)

            # --- Advance state: carry registers forward into next cycle ---
            # T-01 fix: materialise up to _MAX_ADVANCE_PATHS merged paths from
            # cycle N and build an ITE-encoded symbolic store that covers ALL
            # feasible register values.  Previously only the first path was used,
            # causing cycle N+1 to explore an artificially narrowed state space
            # and miss violations that require a different cycle-N end state.
            if cycle_idx < int(num_cycles) - 1:
                logger.info("Advancing register state to cycle %d", cycle_idx + 2)
                for module_name in keys:
                    merged = merged_this_cycle[module_name]

                    # Materialise a bounded prefix of the merged-path iterator.
                    collected: list = []
                    for r in merged:
                        collected.append(r)
                        if len(collected) >= _MAX_ADVANCE_PATHS:
                            break

                    if len(collected) >= _MAX_ADVANCE_PATHS:
                        logger.warning(
                            "Cycle %d module %s: capped ITE encoding at %d paths "
                            "(set _MAX_ADVANCE_PATHS higher for a more precise transfer).",
                            cycle_idx + 1, module_name, _MAX_ADVANCE_PATHS,
                        )

                    if collected:
                        n_collected = len(collected)
                        logger.info(
                            "  ITE-encoding %d cycle-%d path(s) into cycle-%d seed for %s",
                            n_collected, cycle_idx + 1, cycle_idx + 2, module_name,
                        )
                        combined_store = self._build_ite_cycle_store(
                            collected, manager.reg_decls
                        )
                        end_state = SymbolicState()
                        end_state.store = {module_name: combined_store}
                        end_state.pending_nba = {}
                        end_state.dirty = {}
                        # advance_cycle carries registers (ITE exprs) forward and
                        # gives fresh unconstrained BitVec symbols to input wires.
                        next_state = end_state.advance_cycle(
                            module_name, manager.reg_decls,
                            signal_widths=manager.signal_widths.get(module_name, {}),
                        )
                        cycle_store[module_name] = next_state.store[module_name]
                    else:
                        logger.warning(
                            "No feasible paths in cycle %d for module %s; "
                            "carrying forward unchanged store",
                            cycle_idx + 1, module_name
                        )

                # T-20: after all modules are advanced, propagate output ports to
                # parent wires and then parent wires to sibling input ports.
                self._propagate_port_connections(all_instances, cycle_store)


        # Flatten all cycles into one combined per-module result list.
        # Use itertools.chain to avoid materializing large lazy iterators into memory.
        import itertools
        combined_per_module = {}
        for module_name in keys:
            cycle_iters = [cycle_results.get(module_name, []) for cycle_results in per_cycle_results]
            if len(cycle_iters) == 1:
                combined_per_module[module_name] = cycle_iters[0]
            else:
                combined_per_module[module_name] = itertools.chain(*cycle_iters)

        # T-11: temporal_pending assertions are also valid (evaluated per-path)
        valid_assertions = [a for a in manager.assertions
                            if a.get("z3_expr") is not None or a.get("_temporal_pending")]
        if valid_assertions:
            logger.info(f"  Checking {len(valid_assertions)} assertion(s)")
        else:
            logger.info("  Mode: no assertions — enumerating all feasible global path combinations "
                  "(path_count and DFS stats updated)")
            logger.info(f"  Per-module merged results: {len(combined_per_module)} module(s)")
            if max_cross_module_paths is not None:
                logger.info(f"  Stopping after {max_cross_module_paths:,} global path combination(s).")
        logger.info("Phase: cross-module path iteration (DFS) — %s cycle(s)", num_cycles)
        dfs_xmod = DFSCrossModuleIterator(
            per_module_results=combined_per_module,
            num_cycles=int(num_cycles),
            manager=manager,
            enable_early_pruning=True,
            enable_caching=True,
            structural_module_graph=getattr(manager, "structural_module_graph", None),
        )

        cross_stop: Optional[str] = None
        for path_combo, all_pcs, all_stores in dfs_xmod:
            if getattr(self, "timeout", False):
                cross_stop = "timeout"
                break
            manager.path_count += 1
            stats = dfs_xmod.get_stats()
            sparse = manager.path_count <= 3 or manager.path_count % 1_000_000 == 0
            frequent = self.debug and (
                manager.path_count <= 10 or manager.path_count % 100_000 == 0
            )
            if sparse or frequent:
                logger.debug(
                    "  cross-module: {} global path(s) completed; "
                    "outcome_pulls={} (each pull = next merged outcome for one module in this search; "
                    "not intra-module merge steps), "
                    "pruned {}, cache_hits {}".format(
                        manager.path_count,
                        stats["combos_checked"],
                        stats["combos_pruned"],
                        stats["cache_hits"],
                    )
                )

            if valid_assertions:
                violation = self._check_assertions_on_path(
                    manager, visitor, all_pcs, all_stores, modules_dict)
                if violation:
                    stats = dfs_xmod.get_stats()
                    manager.cross_module_stopped_reason = "violation"
                    logger.warning(
                        "Phase: cross-module iteration stopped (assertion violation). "
                        "paths_checked={} ast_branch_visits={} DFS(pulls/pruned/cache_hits)={}/{}/{}".format(
                            manager.path_count,
                            manager.branch_count,
                            stats["combos_checked"],
                            stats["combos_pruned"],
                            stats["cache_hits"],
                        ),

                    )
                    # T-17: label training records whose PC ⊆ violation PC, then flush log
                    _ml_ranker = getattr(self, "_ml_ranker", None)
                    if _ml_ranker is not None:
                        _viol_pc_sig = frozenset(str(c) for c in all_pcs)
                        n_labeled = _ml_ranker.label_violations(_viol_pc_sig)
                        if n_labeled:
                            logger.info("[T-17] Labeled %d path record(s) as violated.", n_labeled)
                        _ml_ranker.flush_log()
                    self.module_depth -= 1
                    return

            if manager.taint_sinks and manager._taint_var_names:
                taint_flow = self._check_taint_on_path(manager, all_stores)
                if taint_flow:
                    stats = dfs_xmod.get_stats()
                    manager.cross_module_stopped_reason = "taint_violation"
                    logger.warning(
                        "Phase: cross-module iteration stopped (IFT taint flow). "
                        "paths_checked={} DFS(pulls/pruned/cache_hits)={}/{}/{}".format(
                            manager.path_count,
                            stats["combos_checked"],
                            stats["combos_pruned"],
                            stats["cache_hits"],
                        ),
                    )
                    # T-17: flush training log on early exit
                    _ml_ranker = getattr(self, "_ml_ranker", None)
                    if _ml_ranker is not None:
                        _ml_ranker.flush_log()
                    self.module_depth -= 1
                    return

            if (
                max_cross_module_paths is not None
                and max_cross_module_paths > 0
                and manager.path_count >= max_cross_module_paths
            ):
                logger.info(
                    f"Phase: cross-module iteration stopped — --max-cross-module-paths "
                    f"({max_cross_module_paths:,}) reached after {manager.path_count:,} path(s).",
                )
                cross_stop = "max_paths"
                break

        stats = dfs_xmod.get_stats()
        timed_out = getattr(self, "timeout", False)
        if cross_stop == "timeout":
            status = "interrupted (timeout)"
            manager.cross_module_stopped_reason = "timeout"
        elif cross_stop == "max_paths":
            status = "stopped (max-cross-module-paths)"
            manager.cross_module_stopped_reason = "max_paths"
        elif timed_out:
            status = "interrupted (timeout)"
            manager.cross_module_stopped_reason = "timeout"
        else:
            status = "complete (exhausted iterator)"
            manager.cross_module_stopped_reason = "complete"
        logger.info(
            "Phase: cross-module iteration {} — paths_checked={} "
            "ast_branch_visits={} (SymbolicDFS if/case/while; 0 common: CFG branches are edge constraints) "
            "DFS(pulls/pruned/cache_hits)={}/{}/{}".format(
                status,
                manager.path_count,
                manager.branch_count,
                stats["combos_checked"],
                stats["combos_pruned"],
                stats["cache_hits"],
            )
        )
        # T-17: flush ML training log on normal completion
        _ml_ranker = getattr(self, "_ml_ranker", None)
        if _ml_ranker is not None:
            _ml_ranker.flush_log()
        self.module_depth -= 1

    def _check_assertions_on_path(self, manager, visitor, all_pcs, all_stores, modules_dict):
        """Check all collected SVA assertions against a feasible merged path.

        For each assertion in manager.assertions, negate the assertion expression
        and check if (PC AND NOT(assertion)) is SAT.  If SAT, the assertion is
        violated: extract and print a counterexample and return True.
        Returns False if no assertion is violated on this path.
        """
        if not manager.assertions:
            return False

        n_assertions = len(manager.assertions)
        for a_idx, assertion_info in enumerate(manager.assertions):
            # T-11: temporal assertions have _temporal_pending set; build Z3 on-the-fly
            if assertion_info.get('_temporal_pending'):
                assertion_z3 = self._build_temporal_z3(
                    assertion_info['temporal_info'], all_stores, assertion_info['module']
                )
                if assertion_z3 is None:
                    continue
            else:
                assertion_z3 = assertion_info.get("z3_expr")
                if assertion_z3 is None:
                    continue
            # Negate the assertion: if SAT, the assertion can be violated
            from z3 import Not, is_bool
            if not is_bool(assertion_z3):
                continue
            # T-08: route through backend for feasibility; always Z3 for model extraction
            backend = getattr(manager, "solver_backend", None) if manager is not None else None
            violation_constraints = list(all_pcs) + [Not(assertion_z3)]
            t0 = time.monotonic()
            if backend is not None:
                is_sat, model = backend.check_sat_with_model(violation_constraints)
            else:
                s = Solver()
                try:
                    s.set("timeout", 10000)
                except Exception:
                    pass
                for c in violation_constraints:
                    s.add(c)
                r = s.check()
                is_sat = (str(r) == "sat")
                model = s.model() if is_sat else None
            dt = time.monotonic() - t0
            if manager is not None:
                manager.assertion_solver_time += dt
            if is_sat:
                # Assertion violation found -- extract counterexample
                symbols_to_values = {}
                if model is not None:
                    for d in model.decls():
                        symbols_to_values[d.name()] = model[d]
                counterexample = {}
                for qualified_signal, expr in all_stores.items():
                    expr_str = str(expr)
                    if expr_str in symbols_to_values:
                        counterexample[qualified_signal] = symbols_to_values[expr_str]
                module = assertion_info.get("module", "<unknown>")
                sr = assertion_info.get("source_range")
                source_pretty = self._format_source_range(
                    sr if sr is not None else assertion_info.get("source")
                )
                z3_s = str(assertion_z3)
                if len(z3_s) > 400:
                    z3_s = z3_s[:400] + " ... [truncated]"
                logger.warning(f"\n=== ASSERTION VIOLATION FOUND ===")
                logger.warning(
                    f"  Assertion: #{a_idx + 1} of {n_assertions} (index in collected assertion list)",
                )
                logger.warning(f"  Module: {module}")
                logger.warning(f"  Kind: {assertion_info.get('kind', '?')}")
                logger.warning(f"  Source: {source_pretty}")
                logger.warning(f"  Property (Z3, must hold; violation uses NOT this): {z3_s}")
                logger.warning(f"  Counterexample: {counterexample}")
                logger.warning(
                    f"  Solver time: feasibility={manager.solver_time:.4f}s, "
                    f"assertions={manager.assertion_solver_time:.4f}s "
                    f"(total {manager.solver_time + manager.assertion_solver_time:.4f}s)",
                )
                logger.warning(f"=================================\n")
                manager.assertion_violation = True
                # T-14: store structured violation info for --output-json
                ce_serialisable = {
                    k: int(v) if hasattr(v, '__int__') else str(v)
                    for k, v in counterexample.items()
                }
                pc_str = " AND ".join(str(c) for c in all_pcs)
                if len(pc_str) > 1000:
                    pc_str = pc_str[:1000] + " ... [truncated]"
                manager.violation_info = {
                    "status": "violation",
                    "assertion": {
                        "index": a_idx + 1,
                        "of": n_assertions,
                        "module": module,
                        "kind": assertion_info.get("kind", "unknown"),
                        "source": source_pretty,
                    },
                    "counterexample": ce_serialisable,
                    "path_depth_cycles": getattr(manager, "cycle", 0),
                    "path_condition": pc_str,
                    "solver_time_s": {
                        "feasibility": round(manager.solver_time, 6),
                        "assertions": round(manager.assertion_solver_time, 6),
                    },
                }
                return True
        return False

    def _propagate_port_connections(self, all_instances: list, cycle_store: dict) -> None:
        """T-20: propagate port values between parent and child module cycle_stores.

        Two-pass algorithm:
          Pass 1 (OUT): child output port → parent wire (child drives parent)
          Pass 2 (IN):  parent wire → child input port (parent feeds child)

        This is called before cycle-0 exploration (after taint injection) and after
        each advance_cycle, enabling cross-module taint propagation.
        """
        # Pass 1: child OUTPUT ports → parent wires
        for instance in all_instances:
            child_path = instance.hierarchicalPath
            if '.' not in child_path:
                continue
            parent_path = child_path.rsplit('.', 1)[0]
            if child_path not in cycle_store or parent_path not in cycle_store:
                continue
            child_store = cycle_store[child_path]
            parent_store = cycle_store[parent_path]
            port_connections = getattr(instance, 'portConnections', None)
            if not port_connections:
                continue
            for pc in port_connections:
                try:
                    if str(getattr(pc.port, 'direction', '')) != 'ArgumentDirection.Out':
                        continue
                    port_name = pc.port.name
                    wire_name = pc.expression.left.symbol.name
                    if port_name in child_store:
                        parent_store[wire_name] = child_store[port_name]
                        logger.debug(
                            "  T-20 OUT: %s.%s → %s.%s",
                            child_path, port_name, parent_path, wire_name,
                        )
                except Exception:
                    pass

        # Pass 2: parent wires → child INPUT ports
        for instance in all_instances:
            child_path = instance.hierarchicalPath
            if '.' not in child_path:
                continue
            parent_path = child_path.rsplit('.', 1)[0]
            if child_path not in cycle_store or parent_path not in cycle_store:
                continue
            child_store = cycle_store[child_path]
            parent_store = cycle_store[parent_path]
            port_connections = getattr(instance, 'portConnections', None)
            if not port_connections:
                continue
            for pc in port_connections:
                try:
                    if str(getattr(pc.port, 'direction', '')) != 'ArgumentDirection.In':
                        continue
                    port_name = pc.port.name
                    wire_name = pc.expression.symbol.name
                    if wire_name in parent_store:
                        child_store[port_name] = parent_store[wire_name]
                        logger.debug(
                            "  T-20 IN: %s.%s → %s.%s",
                            parent_path, wire_name, child_path, port_name,
                        )
                except Exception:
                    pass

    def _check_taint_on_path(self, manager, all_stores: dict) -> bool:
        """IFT: check if any sink signal carries taint from an injected source.

        Uses z3util.get_vars() on each sink signal's symbolic expression; if any
        variable whose name starts with 'TAINT_' appears, an information flow is
        reported and (optionally) a Taint Graph is written for T-19.

        Returns True if a taint flow is detected (causes path iteration to stop).
        """
        from z3 import is_expr
        from z3 import z3util as _z3util

        taint_var_names: set = manager._taint_var_names
        sinks = manager.taint_sinks  # list of (module, signal) tuples

        for sink_module, sink_signal in sinks:
            # Build the qualified key used in all_stores
            qualified_key = f"{sink_module}.{sink_signal}" if sink_module else None

            expr = None
            actual_key = None
            if qualified_key and qualified_key in all_stores:
                expr = all_stores[qualified_key]
                actual_key = qualified_key
            else:
                # Fallback: search by signal suffix (handles single-module or unknown module)
                for k, v in all_stores.items():
                    if k == sink_signal or k.endswith(f".{sink_signal}"):
                        expr = v
                        actual_key = k
                        break

            if expr is None:
                logger.debug("  IFT: sink signal '%s' not found in all_stores", sink_signal)
                continue

            try:
                if not is_expr(expr):
                    continue
                vars_in_expr = _z3util.get_vars(expr)
                tainted_in_sink = [v for v in vars_in_expr if str(v) in taint_var_names]
                if not tainted_in_sink:
                    continue
            except Exception as e:
                logger.debug("  IFT: get_vars error for %s: %s", actual_key, e)
                continue

            # --- Taint flow detected ---
            taint_labels = set()
            for v in tainted_in_sink:
                parts = str(v).split("_")
                # TAINT_{label}_{signal} → parts[1] = label
                if len(parts) >= 3:
                    taint_labels.add(parts[1])
                elif len(parts) == 2:
                    taint_labels.add(parts[1])

            # Count all tainted intermediate signals for context
            tainted_intermediates: list[str] = []
            for k, v in all_stores.items():
                if k == actual_key:
                    continue
                try:
                    if not is_expr(v):
                        continue
                    if any(str(x) in taint_var_names for x in _z3util.get_vars(v)):
                        tainted_intermediates.append(k)
                except Exception:
                    pass

            expr_str = str(expr)
            if len(expr_str) > 300:
                expr_str = expr_str[:300] + " ... [truncated]"

            logger.warning("\n=== IFT TAINT FLOW DETECTED ===")
            logger.warning("  Sink signal  : %s", actual_key)
            logger.warning("  Taint label(s): %s", sorted(taint_labels) or ["<unlabeled>"])
            logger.warning("  TAINT vars in sink expr: %s", [str(v) for v in tainted_in_sink])
            if tainted_intermediates:
                logger.warning(
                    "  Tainted intermediates (%d): %s%s",
                    len(tainted_intermediates),
                    ", ".join(tainted_intermediates[:10]),
                    " ..." if len(tainted_intermediates) > 10 else "",
                )
            logger.warning("  Sink expression (symbolic): %s", expr_str)
            logger.warning("================================\n")

            # T-19: write Taint Graph if output path given
            if manager.taint_graph_output:
                try:
                    from helpers.taint_graph import build_and_write_taint_graph
                    build_and_write_taint_graph(
                        all_stores, tainted_in_sink, sink_signal, manager.taint_graph_output
                    )
                except Exception as tg_err:
                    logger.warning("  T-19: taint graph write failed: %s", tg_err)

            manager.taint_violation = True
            return True

        return False

    # Never called
    def check_state(self, manager, state):
        """Checks the status of the execution and displays the state."""
        if self.done and manager.debug and not manager.is_child and not manager.init_run_flag and not manager.ignore and not manager.abandon:
            logger.debug(f"Cycle {manager.cycle} final state:")
            logger.debug(state.store)
    
            logger.debug(f"Cycle {manager.cycle} final path condition:")
            logger.debug(state.pc)
        elif self.done and not manager.is_child and manager.assertion_violation and not manager.ignore and not manager.abandon:
            logger.debug(f"Cycle {manager.cycle} initial state:")
            logger.debug(manager.initial_store)

            logger.debug(f"Cycle {manager.cycle} final state:")
            logger.debug(state.store)
    
            logger.debug(f"Cycle {manager.cycle} final path condition:")
            logger.debug(state.pc)
        elif manager.debug and not manager.is_child and not manager.init_run_flag and not manager.ignore:
            logger.debug("Initial state:")
            logger.debug(state.store)
                

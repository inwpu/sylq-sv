"""This file is the entrypoint of the execution."""
from __future__ import absolute_import
from __future__ import print_function
import sys
import os
from optparse import OptionParser
import time
import logging
import gc
from engine.execution_engine import ExecutionEngine
import pyslang.driver as ps_driver
from helpers.slang_helpers import SlangSymbolVisitor, SymbolicDFS
import redis
import threading
import time
from logger import logger

gc.collect()

with open('errors.log', 'w'):
    pass
logging.basicConfig(filename='errors.log', level=logging.DEBUG)
logging.debug("Starting over")


INFO = "SylQ-SV Symbolic Execution Engine"
USAGE = "Usage: python3 -m main <num_cycles> <verilog_file>.v > out.txt"

# Global references so timeout_exit can print summary stats and request stop
_engine_ref = None
_start_time_ref = None

def timeout_exit():
    """This only happens when the timer runs out."""
    elapsed = time.process_time() - _start_time_ref if _start_time_ref else 0
    logger.warning("\n=== TIMEOUT: Execution time limit exceeded ===")
    logger.warning(f"  Elapsed time: {elapsed:.4f}s")
    if _engine_ref and hasattr(_engine_ref, '_last_manager'):
        # Mark the engine as timed out so long-running loops can exit cooperatively.
        try:
            setattr(_engine_ref, "timeout", True)
        except Exception:
            pass
        mgr = _engine_ref._last_manager
        if getattr(mgr, "estimated_global_combinations", None) is not None:
            logger.info(
                f"  Paths explored (feasible): {mgr.estimated_global_combinations:,} "
                f"(estimated global product from per-module merge sizes)"
            )
        elif getattr(mgr, "feasible_paths_unknown", False):
            logger.info(
                "  Paths explored (feasible): not summarized as one number (lazy merge — "
                "global product not computed without iterating). See per-module "
                "'feasible merged paths' / merge lines above."
            )
        else:
            logger.info(f"  Paths explored (feasible): {mgr.path_count}")
        logger.info(
            f"  AST branch visits (SymbolicDFS if/case/while): {mgr.branch_count} "
            f"(often 0 in piecewise mode: CFG uses edge constraints, not this counter)"
        )
        _assertions = mgr.assertions if hasattr(mgr, 'assertions') else []
        _n_total   = len(_assertions)
        _n_verified = sum(1 for a in _assertions if a.get('z3_expr') is not None)
        _n_skipped  = _n_total - _n_verified
        logger.info(f"  Assertions found: {_n_total}")
        if _n_skipped > 0:
            logger.warning(f"  Assertions verified: {_n_verified}  |  SKIPPED: {_n_skipped}")
        _feas = getattr(mgr, "solver_time", 0) or 0
        _asrt = getattr(mgr, "assertion_solver_time", 0) or 0
        logger.info(
            f"  Solver time: feasibility={_feas:.4f}s, assertions={_asrt:.4f}s "
            f"(total {_feas + _asrt:.4f}s)"
        )
        if hasattr(mgr, "feasibility_stats_line"):
            logger.debug(f"  {mgr.feasibility_stats_line()}")
        if mgr.assertion_violation:
            logger.warning("  Result: VIOLATION FOUND (see above)")
        elif getattr(mgr, "taint_violation", False):
            logger.warning("  Result: IFT TAINT FLOW DETECTED (see above)")
        elif _n_skipped > 0:
            logger.warning(
                f"  Result: No violation in {_n_verified} verified assertion(s), "
                f"but {_n_skipped} SKIPPED — result may be incomplete"
            )
        else:
            logger.info("  Result: No violation found within time limit")
    logger.info("=======================================")

def showVersion():
    print(INFO)
    print(USAGE)
    sys.exit()
    
def main():
    """Entrypoint of the program."""
    # OR1200 and large designs recurse deeply; avoid RecursionError.
    sys.setrecursionlimit(50000)
    engine: ExecutionEngine = ExecutionEngine()
    optparser = OptionParser()
    optparser.add_option("-v", "--version", action="store_true", dest="showversion",
                         default=False, help="Show the version")
    optparser.add_option("-I", "--include", dest="include", action="append",
                         help="Include path")
    optparser.add_option("-D", dest="define", action="append",
                         default=[], help="Macro Definition")
    optparser.add_option("-B", "--debug", action="store_true", dest="showdebug", help="Debug Mode")
    optparser.add_option("-t", "--top", dest="topmodule",
                         default=None, help="Top module name (filters topInstances to this one)")
    optparser.add_option("--nobind", action="store_true", dest="nobind",
                         default=False, help="No binding traversal, Default=False")
    optparser.add_option("--noreorder", action="store_true", dest="noreorder",
                         default=False, help="No reordering of binding dataflow, Default=False")
    optparser.add_option("-o", "--output", dest="outputfile",
                         default="out.png", help="Graph file name, Default=out.png")
    optparser.add_option("-s", "--search", dest="searchtarget", action="append",
                         default=[], help="Search Target Signal")
    optparser.add_option("--sv", action="store_true", dest="sv",
                         default=False, help="enable SystemVerilog parser")
    optparser.add_option("--walk", action="store_true", dest="walk",
                         default=False, help="Walk contineous signals, Default=False")
    optparser.add_option("--identical", action="store_true", dest="identical",
                         default=False, help="# Identical Laef, Default=False")
    optparser.add_option("--step", dest="step", type='int',
                         default=1, help="# Search Steps, Default=1")
    optparser.add_option("--reorder", action="store_true", dest="reorder",
                         default=False, help="Reorder the contineous tree, Default=False")
    optparser.add_option("--delay", action="store_true", dest="delay",
                         default=False, help="Inset Delay Node to walk Regs, Default=False")
    optparser.add_option("--use_cache", action="store_true", dest="use_cache",
                         default=False, help="Use the query caching, Default=False")
    optparser.add_option("--explore_time", help="Time to explore in seconds", dest="explore_time")
    optparser.add_option(
        "--max-cross-module-paths",
        type="int",
        dest="max_cross_module_paths",
        default=None,
        help="Stop cross-module DFS after N global path combinations. "
             "Omit for no limit (can be very slow on large designs; use --explore_time to cap wall time)",
    )
    optparser.add_option(
        "--log-level",
        dest="log_level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Set Logging level: DEBUG / INFO / WARNING / ERROR / CRITICAL. Default: INFO",
    )
    optparser.add_option(
        "--taint-source",
        dest="taint_source",
        action="append",
        default=[],
        metavar="MODULE.SIGNAL[:LABEL]",
        help=(
            "IFT: mark a signal as a taint source.  "
            "Format: 'module.signal' or 'module.signal:label'.  "
            "Omit module ('signal' or '.signal') to search all modules.  "
            "Repeatable."
        ),
    )
    optparser.add_option(
        "--taint-sink",
        dest="taint_sink",
        action="append",
        default=[],
        metavar="MODULE.SIGNAL",
        help=(
            "IFT: specify a taint sink signal to check for information flows from sources.  "
            "Format: 'module.signal'.  Repeatable."
        ),
    )
    optparser.add_option(
        "--taint-graph",
        dest="taint_graph",
        default=None,
        metavar="OUTPUT_BASE",
        help=(
            "T-19: when a taint flow is detected, write a Taint Graph to "
            "<OUTPUT_BASE>.dot and <OUTPUT_BASE>.json.  "
            "Requires --taint-source and --taint-sink.  "
            "Render with: dot -Tpng <OUTPUT_BASE>.dot -o <OUTPUT_BASE>.png"
        ),
    )
    optparser.add_option(
        "--solver",
        dest="solver",
        default=None,
        choices=["z3", "yices2", "portfolio"],
        metavar="BACKEND",
        help=(
            "T-08: SMT solver backend.  "
            "z3 — Z3 only (default); "
            "yices2 — Yices2 via SMT-LIB2 subprocess (/opt/oss-cad-suite/bin/yices-smt2); "
            "portfolio — race Z3 and Yices2 in parallel, take fastest answer.  "
            "Override default with env SYLQ_SOLVER."
        ),
    )
    optparser.add_option(
        "--output-json",
        dest="output_json",
        default=None,
        metavar="FILE",
        help=(
            "T-14: write a structured JSON result to FILE after analysis.  "
            "On violation: {status, assertion, counterexample, path_depth_cycles, "
            "path_condition, solver_time_s}.  "
            "On no violation: {status, assertions_verified, assertions_skipped}.  "
            "Useful for CI pipelines and automated post-processing."
        ),
    )
    optparser.add_option(
        "--k-induction",
        action="store_true",
        dest="k_induction",
        default=False,
        help=(
            "T-16: after SylQ-SV BMC finds no violation, run SymbiYosys "
            "(sby + yosys-smtbmc) to attempt a complete k-induction proof.  "
            "Proves the property holds for ALL reachable states and all time.  "
            "Requires /opt/oss-cad-suite; set SYLQ_SBY to override sby path.  "
            "Only works for designs with immediate assertions (not SVA concurrent)."
        ),
    )
    optparser.add_option(
        "--k-steps",
        dest="k_steps",
        type="int",
        default=20,
        metavar="N",
        help=(
            "T-16: depth (k) for k-induction BMC base case and induction step.  "
            "Default: 20.  Increase if induction fails to complete the proof."
        ),
    )
    optparser.add_option(
        "--ml-model",
        dest="ml_model",
        default=None,
        metavar="FILE",
        help=(
            "T-17: path to a trained XGBoost / sklearn .pkl model for ML-guided "
            "path prioritization.  If omitted, a heuristic fallback scorer is used.  "
            "Set env SYLQ_ML_PATH_RANK=0 to disable ranking while still collecting data."
        ),
    )
    optparser.add_option(
        "--ml-log-tag",
        dest="ml_log_tag",
        default="",
        metavar="TAG",
        help=(
            "T-17: human-readable tag appended to the training-data JSONL log file name "
            "(e.g. the design or benchmark name).  Default: empty string."
        ),
    )
    optparser.add_option(
        "--ml-no-collect",
        action="store_true",
        dest="ml_no_collect",
        default=False,
        help=(
            "T-17: disable training-data collection (no JSONL log written).  "
            "ML ranking (if a model is loaded) still works."
        ),
    )
    optparser.add_option(
        "--seed-file",
        dest="seed_file",
        default=None,
        metavar="FILE",
        help=(
            "T-18: FuzzSym hybrid fuzzing seed file (JSON).  "
            "Concrete input vectors generated by a property-directed fuzzer are "
            "converted to Z3 BitVecVal overrides and injected into cycle_store "
            "before symbolic exploration begins for each seeded cycle.  "
            "Generate with RandomFuzzer or pass DifuzzRTL output via SecuritySeedConverter."
        ),
    )

    (options, args) = optparser.parse_args()
    logger.setLevel(options.log_level)
    logger.debug(f"Logging level set to {options.log_level}")

    num_cycles = args[0]
    filelist = args[1:]
    original_sv_files = list(filelist)  # T-16: save before filelist.F wrapping

    # Parse --taint-source entries: "module.signal[:label]"
    # Produces list of (module_or_None, signal, label) tuples
    taint_sources: list = []
    for raw in options.taint_source:
        label = ""
        if ":" in raw:
            raw, label = raw.rsplit(":", 1)
        if "." in raw:
            mod, sig = raw.rsplit(".", 1)  # rsplit: handles hierarchical paths like a.b.c → mod=a.b, sig=c
            mod = mod or None  # empty string → None (all modules)
        else:
            mod, sig = None, raw
        taint_sources.append((mod, sig, label or sig))

    # Parse --taint-sink entries: "module.signal" or "hier.module.signal"
    taint_sinks: list = []
    for raw in options.taint_sink:
        if "." in raw:
            mod, sig = raw.rsplit(".", 1)  # rsplit: handles hierarchical paths
            mod = mod or None
        else:
            mod, sig = None, raw
        taint_sinks.append((mod, sig))

    if options.showversion:
        showVersion()

    # T-08: initialise solver backend and attach to engine for downstream use
    from engine.solver_backend import get_backend
    _solver_backend = get_backend(options.solver)
    engine.solver_backend = _solver_backend
    logger.info(f"[T-08] Solver backend: {_solver_backend.name}")

    # T-17: ML-guided path prioritization — create ranker and attach to engine
    try:
        from engine.ml_path_ranker import MLPathRanker as _MLRanker
        _ml_log_tag = getattr(options, "ml_log_tag", "") or ""
        _ml_model   = getattr(options, "ml_model", None)
        _ml_collect = not getattr(options, "ml_no_collect", False)
        engine._ml_ranker = _MLRanker(
            model_path=_ml_model,
            log_tag=_ml_log_tag,
            collect_data=_ml_collect,
        )
        if engine._ml_ranker.has_model:
            logger.info("[T-17] ML path ranker: model loaded from %s", _ml_model)
        else:
            logger.info("[T-17] ML path ranker: heuristic fallback (no model loaded)")
        if _ml_collect:
            logger.info("[T-17] Training data collection: %s", engine._ml_ranker.log_path)
        # Store design name on engine for embedding in training records
        engine._ml_design_name = _ml_log_tag
    except Exception as _ml_exc:
        logger.warning("[T-17] ML path ranker unavailable: %s", _ml_exc)
        engine._ml_ranker = None

    if options.use_cache:
        engine.cache = redis.Redis(host='localhost', port=6379, db=0)

    timer = None
    if options.explore_time:
        timer = threading.Timer(int(options.explore_time), timeout_exit)
        timer.start()

    if options.showdebug:
        engine.debug = True

    for f in filelist:
        if not os.path.exists(f):
            raise IOError("file not found: " + f)

    # Create a .F file listing all source files (pyslang expects command files, not source files directly).
    # If the single argument is already a .F/.f file, use it as the file list; otherwise write filelist.F.
    # Include paths (-I) are written as +incdir+<path> lines.
    if len(filelist) == 1 and (filelist[0].endswith('.F') or filelist[0].endswith('.f')):
        if not os.path.exists(filelist[0]):
            raise IOError("file list not found: " + filelist[0])
        # If user-provided .F file and we have includes, prepend them to a new file
        if options.include:
            with open(filelist[0], 'r') as orig:
                orig_content = orig.read()
            flist_path = "filelist.F"
            with open(flist_path, "w") as flist:
                for inc in options.include:
                    flist.write(f"+incdir+{inc}\n")
                flist.write(orig_content)
            filelist = [flist_path]
    elif len(filelist) >= 1:
        flist_path = "filelist.F"
        with open(flist_path, "w") as flist:
            if options.include:
                for inc in options.include:
                    flist.write(f"+incdir+{inc}\n")
            for f in filelist:
                flist.write(f + "\n")
        filelist = [flist_path]

    if len(filelist) == 0:
        showVersion()
    
    if options.sv:
        start = time.process_time()
        driver = ps_driver.Driver()
        driver.addStandardArgs()
        driver.processCommandFiles(filelist[0], True, True)
        driver.processOptions()
        driver.parseAllSources()
        
        compilation = driver.createCompilation()

        # pyslang 9.x has runFullCompilation; 7.x has reportCompilation
        if hasattr(driver, 'runFullCompilation'):
            successful_compilation = driver.runFullCompilation(False)
        else:
            successful_compilation = driver.reportCompilation(compilation, False)
        if successful_compilation: 
            root = compilation.getRoot()
            top_instances = root.topInstances

            if options.topmodule:
                filtered = [t for t in top_instances if t.name == options.topmodule]
                if not filtered:
                    all_names = [t.name for t in top_instances]
                    logger.error(f"ERROR: --top '{options.topmodule}' not found in topInstances: {all_names}",
                          file=sys.stderr)
                    exit(1)
                top_instances = filtered
                logger.info(f"--top: filtered to {options.topmodule} "
                      f"(skipping {len(root.topInstances) - 1} other top-level modules)")

            my_visitor_for_symbol = SymbolicDFS(num_cycles)

            symbol_visitor = SlangSymbolVisitor()

            # Store global refs for timeout reporting
            global _engine_ref, _start_time_ref
            _engine_ref = engine
            _start_time_ref = start
            logger.info(f"=== STARTING SYMBOLIC EXECUTION ===, top_instances = {(top_instances)}")

            # T-18: FuzzSym seed loading
            _seed_inputs = None
            if getattr(options, "seed_file", None):
                try:
                    from helpers.seed_converter import SecuritySeedConverter
                    _ssc = SecuritySeedConverter()
                    _seed_data = _ssc.load_seed_file(options.seed_file)
                    _seed_inputs = _ssc.to_cycle_store_patches(
                        _seed_data, getattr(engine, "_signal_widths_cache", None) or {}
                    )
                    logger.info(
                        "[T-18] FuzzSym: seed loaded (%d seeded cycle(s))", len(_seed_inputs)
                    )
                except Exception as _seed_exc:
                    logger.warning("[T-18] Seed file load failed: %s", _seed_exc)

            engine.execute_sv(
                my_visitor_for_symbol,
                top_instances,
                None,
                num_cycles,
                max_cross_module_paths=options.max_cross_module_paths,
                taint_sources=taint_sources or None,
                taint_sinks=taint_sinks or None,
                taint_graph_output=options.taint_graph,
                seed_inputs=_seed_inputs,
            )
            symbol_visitor.visit(top_instances)
            logger.debug(
                "  AST scan (SlangSymbolVisitor): branch_points={} paths={}".format(
                    symbol_visitor.branch_points, symbol_visitor.paths
                )
            )

        end = time.process_time()
        elapsed = end - start

        # --- Final summary report ---
        logger.info("\n=== EXECUTION SUMMARY ===")
        logger.info(f"  Elapsed time: {elapsed:.4f}s")
        if hasattr(engine, '_last_manager'):
            mgr = engine._last_manager
            if getattr(mgr, "estimated_global_combinations", None) is not None:
                logger.info(
                    f"  Paths explored (feasible): {mgr.estimated_global_combinations:,} "
                    f"(estimated global product from per-module merge sizes)",
                )
            elif getattr(mgr, "feasible_paths_unknown", False):
                logger.info(
                    "  Paths explored (feasible): not summarized as one number (lazy merge — "
                    "see log above for per-module feasible merged paths).",
                )
            else:
                logger.info(f"  Paths explored (feasible): {mgr.path_count}")
            logger.debug(
                f"  AST branch visits (SymbolicDFS if/case/while): {mgr.branch_count} "
                f"(often 0 in piecewise mode: CFG uses edge constraints, not this counter)"
            )
            assertions = mgr.assertions if hasattr(mgr, 'assertions') else []
            n_assertions = len(assertions)
            # T-11: _temporal_pending assertions are also verified (evaluated per-path)
            n_verified  = sum(1 for a in assertions
                              if a.get('z3_expr') is not None or a.get('_temporal_pending'))
            n_skipped   = n_assertions - n_verified
            logger.info(f"  Assertions found: {n_assertions}")
            if n_skipped > 0:
                logger.warning(
                    f"  Assertions verified: {n_verified}  |  SKIPPED (no Z3 expr): {n_skipped}"
                )
                for a in assertions:
                    if a.get('z3_expr') is None and not a.get('_temporal_pending'):
                        logger.warning(
                            "    SKIPPED [%s] %s  —  %s",
                            a.get('kind', '?'),
                            a.get('source', '<unknown>'),
                            a.get('skip_reason', 'unknown'),
                        )
            else:
                logger.info(f"  Assertions verified: {n_verified}")
            logger.info(
                f"  Solver time: feasibility={mgr.solver_time:.4f}s, "
                f"assertions={getattr(mgr, 'assertion_solver_time', 0) or 0:.4f}s "
                f"(total {mgr.solver_time + (getattr(mgr, 'assertion_solver_time', 0) or 0):.4f}s)"
            )
            if hasattr(mgr, "feasibility_stats_line"):
                logger.debug(f"  {mgr.feasibility_stats_line()}")
            taint_violation = getattr(mgr, "taint_violation", False)
            taint_mode = bool(taint_sources or taint_sinks)
            if taint_mode:
                logger.info(
                    "  IFT mode: %d source(s), %d sink(s)",
                    len(taint_sources), len(taint_sinks),
                )
            if mgr.assertion_violation:
                logger.info("  Result: ASSERTION VIOLATION FOUND")
            elif taint_violation:
                logger.warning("  Result: IFT TAINT FLOW DETECTED (see === IFT === above)")
                if options.taint_graph:
                    logger.info("  T-19: Taint Graph → %s.dot / %s.json", options.taint_graph, options.taint_graph)
            elif taint_mode and not taint_violation:
                logger.info("  Result: IFT — no taint flow detected to any sink")
            elif n_verified > 0 and n_skipped == 0:
                logger.info("  Result: All paths explored, no violations")
            elif n_verified > 0 and n_skipped > 0:
                logger.warning(
                    f"  Result: No violation in {n_verified} verified assertion(s), "
                    f"but {n_skipped} assertion(s) were SKIPPED and could not be checked"
                )
            elif n_verified == 0 and n_skipped > 0:
                logger.warning(
                    f"  Result: All {n_skipped} assertion(s) SKIPPED — no assertion was verified"
                )
            elif getattr(mgr, "cross_module_stopped_reason", "") == "complete":
                logger.info("  Result: Cross-module enumeration finished (exhausted feasible combinations)")
            elif getattr(mgr, "cross_module_stopped_reason", "") == "max_paths":
                logger.info("  Result: Cross-module enumeration stopped at --max-cross-module-paths limit")
            elif getattr(mgr, "cross_module_stopped_reason", "") == "timeout":
                logger.warning("  Result: Cross-module enumeration interrupted (timeout)")
            else:
                logger.info("  Result: Exploratory run complete (no assertions in design)")

            # T-14: write structured JSON result if --output-json requested
            if getattr(options, "output_json", None):
                import json as _json
                if mgr.assertion_violation and hasattr(mgr, "violation_info"):
                    result_doc = mgr.violation_info
                elif taint_violation:
                    result_doc = {
                        "status": "taint_violation",
                        "assertions_verified": n_verified,
                        "assertions_skipped": n_skipped,
                    }
                else:
                    result_doc = {
                        "status": "no_violation",
                        "assertions_verified": n_verified,
                        "assertions_skipped": n_skipped,
                    }
                try:
                    with open(options.output_json, "w") as _jf:
                        _json.dump(result_doc, _jf, indent=2, default=str)
                    logger.info("  T-14: JSON result → %s", options.output_json)
                except Exception as _je:
                    logger.warning("  T-14: failed to write JSON: %s", _je)

            # T-16: k-induction proof (only when no SylQ-SV violation found)
            if getattr(options, "k_induction", False) and not mgr.assertion_violation:
                from engine.kinduction import KInductionProver
                logger.info("\n=== T-16: K-INDUCTION PROOF ===")
                _k_steps = getattr(options, "k_steps", 20)
                _prover = KInductionProver()
                logger.info(
                    "  Running sby (k=%d) on: %s",
                    _k_steps, ", ".join(original_sv_files),
                )
                _k_result = _prover.run(
                    original_sv_files,
                    top_module=options.topmodule,
                    k_steps=_k_steps,
                )
                if _k_result.status == "proved":
                    logger.info("  [T-16] PROVED: %s", _k_result.detail)
                elif _k_result.status == "cex":
                    logger.warning("  [T-16] CEX: %s", _k_result.detail)
                elif _k_result.status == "compile_error":
                    logger.warning(
                        "  [T-16] COMPILE ERROR (expected for SVA concurrent assertions): %s",
                        _k_result.detail,
                    )
                elif _k_result.status == "bmc_pass_no_proof":
                    logger.warning("  [T-16] BMC PASS / PROOF INCOMPLETE: %s", _k_result.detail)
                else:
                    logger.error("  [T-16] TOOL ERROR: %s", _k_result.detail)
                logger.info("=== T-16 END ===")

        logger.info("=========================")

        if timer:
            timer.cancel()
        exit()

if __name__ == '__main__':
    main()
"""General utility functions used across the codebase"""
import threading
from z3 import BitVec as _Z3BitVec

to_binary_padding = 128

_symbol_counter: int = 0
_symbol_lock = threading.Lock()


def to_binary(i: int, digits: int = 128) -> str:
    num: str = bin(i)[2:]
    padding_len: int = digits - len(num)
    return ("0" * padding_len) + num


def fresh_symbol(signal_name: str = "") -> str:
    """Return a globally unique symbolic variable name using a monotonic counter.

    Format: v{n}_{signal_name}  (e.g. 'v42_req')  or  v{n}  if no name given.
    Guaranteed unique within a process; replaces the probabilistic random-string
    approach that carried a theoretical collision risk on very long runs.
    Thread-safe: counter is incremented under a lock.
    """
    global _symbol_counter
    with _symbol_lock:
        n = _symbol_counter
        _symbol_counter += 1
    suffix = f"_{signal_name}" if signal_name else ""
    return f"v{n}{suffix}"


def init_symbol() -> str:
    """Backward-compatible alias for fresh_symbol() with no signal name."""
    return fresh_symbol()


def make_taint_symbol(signal_name: str, label: str = "", width: int = 32):
    """Create a Z3 BitVec whose name is prefixed with TAINT_ for IFT tracking.

    The TAINT_ prefix lets z3util.get_vars() identify tainted variables at path
    endpoints without any additional bookkeeping in the symbolic execution loop.

    Format: TAINT_{label}_{signal}  or  TAINT_{signal}  when label is empty.
    """
    safe = lambda s: s.replace(".", "_").replace("-", "_").replace("[", "_").replace("]", "")
    name = f"TAINT_{safe(label)}_{safe(signal_name)}" if label else f"TAINT_{safe(signal_name)}"
    return _Z3BitVec(name, width)



from __future__ import annotations
from .deps import Any, Dict, os, re, shutil, sys

# ══════════════════════════════════════════════════════════════════════════════
#  TERMINAL DETECTION & COLOR SYSTEM
# ══════════════════════════════════════════════════════════════════════════════

def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

_COLOR_ENABLED = _supports_color()

def _term_width() -> int:
    try:
        return shutil.get_terminal_size((100, 24)).columns
    except Exception:
        return 100


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    UNDER   = "\033[4m"
    BG_RED  = "\033[41m"
    BG_BLUE = "\033[44m"


def clr(text: Any, *codes: str) -> str:
    if not _COLOR_ENABLED:
        return str(text)
    return "".join(codes) + str(text) + C.RESET


def plain(text: Any) -> str:
    """Text out of a hive may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))

def strip_ansi(s: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', s)


RISK_COLOR: Dict[str, str] = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.GREEN,
    "INFO":     C.CYAN,
}

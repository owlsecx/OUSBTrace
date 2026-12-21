

from __future__ import annotations
from .deps import REGISTRY_OK, platform
from .ui import C, _term_width, clr

# ══════════════════════════════════════════════════════════════════════════════
#  PRINT HELPERS
# ══════════════════════════════════════════════════════════════════════════════

W = _term_width()

def _hr(char: str = "─", color_code: str = C.CYAN) -> str:
    return clr(char * min(W, 80), color_code)

def banner():
    print(clr(r"""
  ██████╗ ██╗   ██╗███████╗██████╗ ████████╗██████╗  █████╗  ██████╗███████╗
 ██╔═══██╗██║   ██║██╔════╝██╔══██╗╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝
 ██║   ██║██║   ██║███████╗██████╔╝   ██║   ██████╔╝███████║██║     █████╗
 ██║   ██║██║   ██║╚════██║██╔══██╗   ██║   ██╔══██╗██╔══██║██║     ██╔══╝
 ╚██████╔╝╚██████╔╝███████║██████╔╝   ██║   ██║  ██║██║  ██║╚██████╗███████╗
  ╚═════╝  ╚═════╝ ╚══════╝╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝
""", C.CYAN))
    print(clr("         USB Forensic Trace Analyzer", C.MAGENTA + C.BOLD) +
          clr("  ·  v1.0", C.YELLOW))
    print(clr("         USBSTOR · Mounted · Enum\\USB · Timeline · Anomalies · Risk", C.WHITE))
    print()
    rk_c = C.GREEN if REGISTRY_OK else C.RED
    rk_t = "✔  Ready" if REGISTRY_OK else "✘  MISSING — pip install python-registry"
    plat = platform.system() + " " + platform.release()
    print(clr("  Developer : ", C.DIM) + clr("khaled.s.haddad", C.CYAN) +
          clr("   |   owlsec.org", C.DIM) +
          clr("   |   python-registry : ", C.DIM) + clr(rk_t, rk_c))
    print(clr("  Platform  : ", C.DIM) + clr(plat, C.DIM) +
          clr("   |   Python : ", C.DIM) + clr(platform.python_version(), C.DIM))
    print(_hr())
    print()

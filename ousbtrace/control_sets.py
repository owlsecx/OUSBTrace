

from __future__ import annotations
from .deps import Any, List, Tuple

# ══════════════════════════════════════════════════════════════════════════════
#  CONTROL SET DETECTION
# ══════════════════════════════════════════════════════════════════════════════

def detect_control_set(reg: Any) -> Tuple[str, List[str]]:
    all_css: List[str] = []
    try:
        root = reg.root()
        for k in root.subkeys():
            if k.name().lower().startswith("controlset"):
                all_css.append(k.name())
    except Exception:
        pass
    try:
        sel = reg.open("Select")
        cur = sel.value("Current").value()
        active = f"ControlSet{cur:03d}"
        if active not in all_css:
            all_css.insert(0, active)
        return active, all_css
    except Exception:
        pass
    if all_css:
        return all_css[0], all_css
    return "ControlSet001", ["ControlSet001"]

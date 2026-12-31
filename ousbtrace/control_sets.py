from __future__ import annotations
from .deps import List, Tuple, re
from .regf import Hive, HiveError
#  CONTROL SET DETECTION

def detect_control_set(hive: Hive) -> Tuple[str, List[str]]:
    """(the one Windows used last, all of them)"""
    every = sorted(k.name for k in hive.root.subkeys() if re.fullmatch(r"controlset\d+", k.name, re.I))
    if not every:
        raise HiveError("this is no SYSTEM hive: it has no ControlSet")
    select  = hive.open("Select")
    current = select.text("Current") if select else None
    active  = f"ControlSet{int(current):03d}" if current and current.isdigit() else ""
    return next((c for c in every if c.lower() == active.lower()), every[0]), every

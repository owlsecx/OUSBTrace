

from __future__ import annotations
from .deps import Any, Dict, List
from .ui import C, RISK_COLOR, clr, plain
from .utils import nfo, ok, section

# ══════════════════════════════════════════════════════════════════════════════
#  DISPLAY HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _day(value: Any) -> str:
    return (value or "—")[:19].replace("T", " ")

def _print_devices(devices: List[Dict], limit: int = 50):
    shown = devices[:limit]
    section(f"USB storage devices  ({len(devices)} total / showing {len(shown)})")
    bar = "  " + clr("│", C.YELLOW) + "  "
    for d in shown:
        name = d.get("friendly_name") or f"{d.get('vendor') or ''} {d.get('product') or ''}".strip() or d["class"]
        ids  = f"  [{d['vid']}:{d['pid']}] {d['manufacturer']}" if d.get("vid") else ""
        print(bar + clr(plain(name), C.WHITE + C.BOLD) + clr(plain(ids), C.DIM))
        print(bar + clr("  serial   ", C.CYAN) + (clr(plain(d["serial"]), C.WHITE) if d.get("has_serial") else clr(f"none (Windows made up {plain(d['instance_id'])})", C.DIM)))
        print(bar + clr("  first    ", C.CYAN) + clr(_day(d.get("first_install")), C.WHITE) + clr("   last connected ", C.CYAN) + clr(_day(d.get("last_arrival")), C.WHITE) +
              clr("   removed ", C.CYAN) + clr(_day(d.get("last_removal")), C.WHITE))
        for label, values in (("drive", d.get("drive_letters")), ("volume", d.get("volume_names")), ("users", d.get("users"))):
            if values:
                print(bar + clr(f"  {label:<9}", C.CYAN) + clr(plain(", ".join(values)), C.WHITE))
    if len(devices) > limit:
        nfo(f"  {len(devices) - limit} more devices — export for full list")

def _print_anomalies(anomalies: List[Dict], limit: int = 50):
    if not anomalies:
        ok("No anomalies detected.")
        return
    section(f"Anomalies  ({len(anomalies)} found)")
    for a in anomalies[:limit]:
        rc = RISK_COLOR.get(a.get("risk", "LOW"), C.WHITE)
        print("  " + clr("│", C.YELLOW) + "  " +
              clr(f"[{a.get('risk','?')}]".ljust(11), rc) +
              clr(f"{a.get('type','?'):<24}", C.WHITE) +
              clr(plain(a.get("detail", "")), C.DIM))
        if a.get("device"):
            print("  " + clr("│", C.YELLOW) + "  " + clr(" " * 11 + plain(a["device"]), C.DIM))
    if len(anomalies) > limit:
        nfo(f"  {len(anomalies) - limit} more anomalies — see exported report")


def _print_timeline(events: List[Dict], limit: int = 50):
    section(f"Timeline  ({len(events)} events / showing {min(limit, len(events))})")
    for e in events[-limit:]:
        tone  = C.MAGENTA if "INSTALL" in e["type"] else C.CYAN if e["type"] == "OPENED_BY_USER" else C.WHITE
        extra = "".join(f"  {x}" for x in (e.get("friendly_name"), e.get("drive_letter"), e.get("note")) if x)
        print("  " + clr("│", C.YELLOW) + "  " + clr(_day(e["timestamp"]), C.DIM) + "  " + clr(e["type"].ljust(18), tone) + clr(plain(e["device"]), C.WHITE) + clr(plain(extra), C.CYAN))

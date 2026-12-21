

from __future__ import annotations
from .deps import Dict, List
from .ui import C, RISK_COLOR, clr
from .utils import nfo, ok, section

# ══════════════════════════════════════════════════════════════════════════════
#  DISPLAY HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _print_devices(devices: List[Dict], limit: int = 50):
    shown = devices[:limit]
    section(f"USBSTOR Devices  ({len(devices)} total / showing {len(shown)})")
    header = (clr("  Instance ID".ljust(44), C.CYAN + C.BOLD) +
              clr("Manufacturer".ljust(24), C.CYAN + C.BOLD) +
              clr("Last Modified", C.CYAN + C.BOLD))
    print("  " + clr("│", C.YELLOW) + "  " + header)
    print("  " + clr("│", C.YELLOW) + "  " + clr("─" * 78, C.DIM))
    for d in shown:
        iid = d.get("instance_id", "?")[:42].ljust(44)
        mfg = (d.get("manufacturer") or "Unknown")[:22].ljust(24)
        ts  = (d.get("last_modified") or "—")[:19]
        fn  = d.get("friendly_name", "")
        vid = d.get("vid", "")
        pid = d.get("pid", "")
        vp  = f"  [{vid}:{pid}]" if vid else ""
        print("  " + clr("│", C.YELLOW) + "  " +
              clr(iid, C.WHITE) + clr(mfg, C.DIM) + clr(ts, C.DIM))
        if fn or vp:
            extra = (clr(f"  → {fn[:45]}", C.CYAN) if fn else "") + clr(vp, C.DIM)
            print("  " + clr("│", C.YELLOW) + "       " + extra)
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
              clr(f"{a.get('type','?'):<34}", C.WHITE) +
              clr(a.get("detail", "")[:45], C.DIM))
    if len(anomalies) > limit:
        nfo(f"  {len(anomalies) - limit} more anomalies — see exported report")


def _print_timeline(events: List[Dict], limit: int = 50):
    section(f"Timeline  ({len(events)} events / showing {min(limit, len(events))})")
    for e in events[-limit:]:
        ts    = (e.get("timestamp") or "?")[:19]
        etype = e.get("type", "?")
        dev   = e.get("device", "?")[:35]
        fn    = e.get("friendly_name", "")
        drive = e.get("drive_letter", "")
        tc    = (C.MAGENTA if "INSTALL" in etype else
                 C.CYAN    if "MOUNT"   in etype else C.WHITE)
        suffix = ""
        if fn:    suffix += clr(f"  [{fn[:20]}]", C.CYAN)
        if drive: suffix += clr(f"  {drive}", C.GREEN)
        print("  " + clr("│", C.YELLOW) + "  " +
              clr(ts, C.DIM) + "  " +
              clr(etype[:20].ljust(22), tc) +
              clr(dev, C.DIM) + suffix)

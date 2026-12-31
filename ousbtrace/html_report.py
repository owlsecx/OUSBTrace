from __future__ import annotations
from .deps import Any, Dict, List
from .config import VERSION
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
#  HTML REPORT GENERATOR

def generate_html_report(result: Dict, hive_path: str = "") -> str:
    """Self-contained page; every text is escaped."""
    meta, stats = result["meta"], result["stats"]

    def table(rows: List[Dict], heads: Dict[str, str]) -> str:
        def cell(v: Any) -> str:
            return ", ".join(map(str, v)) if isinstance(v, list) else "" if v is None else str(v)
        return html_table(list(heads.values()), [[cell(r.get(k)) for k in heads] for r in rows], True) if rows else "<p>none</p>"

    body = html_tiles([("Risk", f"{result['risk_score']:.0f}/100", result["severity"])] + [(k.replace("_", " "), v, "") for k, v in stats.items()])
    if result["notes"]:
        body += "<h2>To know about this result</h2>" + html_table(["Note"], [[n] for n in result["notes"]])
    body += "<h2>Evidence</h2>" + html_table(["Name", "Value"], [[k.replace("_", " "), v] for k, v in meta.items() if v])
    body += f"<h2>Anomalies ({len(result['anomalies'])})</h2>" + (html_table(["Risk", "Type", "Device", "Detail"], [
        [(html_chip(a["risk"], a["risk"].lower()), ""), a["type"], a["device"], a["detail"]] for a in result["anomalies"]]) if result["anomalies"] else "<p>none</p>")
    body += html_search("Filter all tables…")
    body += f"<h2>Storage devices ({len(result['devices'])})</h2>" + table(result["devices"], {
        "friendly_name": "Name", "serial": "Serial", "vid": "VID", "pid": "PID", "manufacturer": "Manufacturer", "first_install": "First install", "last_arrival": "Last connected",
        "last_removal": "Last removed", "drive_letters": "Drive", "volume_names": "Volume", "users": "Users", "class": "Class", "instance_id": "Instance", "last_modified": "Key written"})
    body += f"<h2>Timeline ({len(result['timeline'])})</h2>" + table(result["timeline"], {
        "timestamp": "Time (UTC unless noted)", "type": "Event", "device": "Device", "friendly_name": "Name", "drive_letter": "Drive", "note": "Note"})
    body += f"<h2>All USB devices ({len(result['usb_enum'])})</h2>" + table(result["usb_enum"], {
        "vid": "VID", "pid": "PID", "manufacturer": "Manufacturer", "device_desc": "Description", "service": "Service", "serial": "Serial", "first_install": "First install", "last_arrival": "Last connected"})
    body += f"<h2>Drive letters and volumes ({len(result['mounted'])})</h2>" + table(result["mounted"], {"name": "Name", "raw_type": "Kind", "value": "Points to"})
    return html_page("OUSBTrace", VERSION, "khaled.s.haddad · owlsec.org", "USB history", [("Hive", hive_path), ("Written", meta["generated_utc"])], body)



from __future__ import annotations
from .deps import Any, Dict, html_mod, os

# ══════════════════════════════════════════════════════════════════════════════
#  HTML REPORT GENERATOR
# ══════════════════════════════════════════════════════════════════════════════

def _he(s: Any) -> str:
    return html_mod.escape(str(s) if s is not None else "")


def generate_html_report(result: Dict, hive_path: str = "") -> str:
    meta      = result.get("meta", {})
    stats     = result.get("stats", {})
    devices   = result.get("devices", [])
    anomalies = result.get("anomalies", [])
    timeline  = result.get("timeline", [])
    risk      = result.get("risk_score", 0)
    sev       = result.get("severity", "INFO")
    factors   = result.get("risk_factors", [])

    sev_colors = {
        "CRITICAL": "#ff4444", "HIGH": "#ff8800",
        "MEDIUM": "#ffdd00",   "LOW": "#44ff88", "INFO": "#44ddff"
    }
    sev_c = sev_colors.get(sev, "#ffffff")

    def badge(text: str, color: str) -> str:
        return (f'<span style="background:{color};color:#111;padding:2px 8px;'
                f'border-radius:4px;font-size:0.8em;font-weight:bold;">{_he(text)}</span>')

    risk_badge = badge(f"{sev}  {risk}/100", sev_c)

    dev_rows = ""
    for d in devices:
        dev_rows += f"""
        <tr>
          <td title="{_he(d.get('instance_id',''))}">{_he((d.get('instance_id') or '')[:52])}</td>
          <td>{_he(d.get('class',''))}</td>
          <td>{_he(d.get('friendly_name',''))}</td>
          <td>{_he(d.get('manufacturer',''))}</td>
          <td>{_he(d.get('vid',''))}</td>
          <td>{_he(d.get('pid',''))}</td>
          <td>{_he(d.get('last_modified',''))}</td>
        </tr>"""

    anom_rows = ""
    for a in anomalies:
        ac = sev_colors.get(a.get("risk", "INFO"), "#ffffff")
        anom_rows += f"""
        <tr>
          <td>{badge(a.get('risk','?'), ac)}</td>
          <td>{_he(a.get('type',''))}</td>
          <td title="{_he(a.get('device',''))}">{_he((a.get('device') or '')[:55])}</td>
          <td>{_he(a.get('detail',''))}</td>
        </tr>"""

    tl_rows = ""
    for e in timeline[-300:]:
        tl_rows += f"""
        <tr>
          <td>{_he(e.get('timestamp',''))}</td>
          <td>{_he(e.get('type',''))}</td>
          <td title="{_he(e.get('device',''))}">{_he((e.get('device') or '')[:55])}</td>
          <td>{_he(e.get('friendly_name',''))}</td>
          <td>{_he(e.get('drive_letter',''))}</td>
        </tr>"""

    factors_html = "".join(f"<li>{_he(f)}</li>" for f in factors)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>OUSBTrace v1.0 — USB Forensic Report</title>
<style>
:root{{--bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--border:#30363d;
      --text:#c9d1d9;--muted:#8b949e;--cyan:#58a6ff;--green:#56d364;
      --yellow:#e3b341;--red:#f85149;--orange:#d29922;}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{background:var(--bg);color:var(--text);font-family:'Segoe UI',monospace;font-size:14px;}}
header{{background:var(--bg2);border-bottom:1px solid var(--border);padding:24px 32px;}}
header h1{{color:var(--cyan);font-size:1.6em;letter-spacing:2px;}}
header p{{color:var(--muted);font-size:0.85em;margin-top:6px;}}
.container{{max-width:1400px;margin:0 auto;padding:24px 32px;}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:26px;}}
.card{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:16px;text-align:center;}}
.card .val{{font-size:2em;font-weight:bold;color:var(--cyan);}}
.card .lbl{{color:var(--muted);font-size:0.78em;margin-top:4px;}}
.risk-bar{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:20px;margin-bottom:26px;}}
.risk-bar h2{{color:var(--yellow);font-size:0.95em;margin-bottom:10px;}}
.bar-outer{{background:var(--bg3);border-radius:6px;height:20px;overflow:hidden;}}
.bar-inner{{height:100%;border-radius:6px;background:linear-gradient(90deg,#56d364,#e3b341,#f85149);}}
.factors{{margin-top:10px;color:var(--muted);font-size:0.82em;}}
.factors li{{margin:3px 0 3px 16px;}}
section.block{{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:18px;margin-bottom:26px;}}
section.block h2{{color:var(--cyan);font-size:0.95em;margin-bottom:12px;border-bottom:1px solid var(--border);padding-bottom:7px;}}
table{{width:100%;border-collapse:collapse;font-size:0.8em;}}
th{{background:var(--bg3);color:var(--cyan);text-align:left;padding:7px 9px;border-bottom:1px solid var(--border);position:sticky;top:0;z-index:1;}}
td{{padding:6px 9px;border-bottom:1px solid var(--border);color:var(--text);word-break:break-all;}}
tr:hover td{{background:var(--bg3);}}
.meta{{font-size:0.78em;color:var(--muted);line-height:2;}}
.meta span{{color:var(--text);font-family:monospace;}}
footer{{text-align:center;padding:18px;color:var(--muted);font-size:0.78em;border-top:1px solid var(--border);margin-top:10px;}}
.tbl-wrap{{overflow-x:auto;max-height:480px;overflow-y:auto;}}
input.search{{background:var(--bg3);border:1px solid var(--border);color:var(--text);padding:5px 10px;border-radius:4px;width:240px;margin-bottom:8px;font-size:0.85em;}}
</style>
</head>
<body>
<header>
  <h1>⚡ OUSBTrace v1.0 — USB Forensic Trace Report</h1>
  <p>Developer: khaled.s.haddad &nbsp;·&nbsp; owlsec.org &nbsp;·&nbsp;
     Generated: {_he(meta.get('generated_utc',''))} &nbsp;·&nbsp;
     Hive: {_he(os.path.basename(hive_path) if hive_path else '—')}</p>
</header>
<div class="container">
  <div class="grid">
    <div class="card"><div class="val">{stats.get('devices',0)}</div><div class="lbl">USB Devices</div></div>
    <div class="card"><div class="val">{stats.get('mount_points',0)}</div><div class="lbl">Mount Points</div></div>
    <div class="card"><div class="val">{stats.get('usb_enum',0)}</div><div class="lbl">USB Enum</div></div>
    <div class="card"><div class="val" style="color:var(--red);">{stats.get('anomalies',0)}</div><div class="lbl">Anomalies</div></div>
    <div class="card"><div class="val">{stats.get('timeline_events',0)}</div><div class="lbl">Timeline Events</div></div>
    <div class="card"><div class="val" style="color:{sev_c};">{risk}</div><div class="lbl">Risk Score</div></div>
  </div>
  <div class="risk-bar">
    <h2>⚠ Risk Assessment &nbsp; {risk_badge}</h2>
    <div class="bar-outer"><div class="bar-inner" style="width:{risk}%;"></div></div>
    <ul class="factors">{factors_html}</ul>
  </div>
  <section class="block">
    <h2>📋 Evidence Metadata</h2>
    <div class="meta">
      Hive Path: <span>{_he(meta.get('hive_path','—'))}</span><br>
      SHA-256: <span>{_he(meta.get('hive_sha256','—'))}</span><br>
      Control Set: <span>{_he(meta.get('control_set','—'))}</span> &nbsp;|&nbsp;
      Platform: <span>{_he(meta.get('platform','—'))}</span> &nbsp;|&nbsp;
      Python: <span>{_he(meta.get('python','—'))}</span>
    </div>
  </section>
  <section class="block">
    <h2>💾 USBSTOR Devices ({len(devices)})</h2>
    <input class="search" oninput="filterTable(this,'devTable')" placeholder="🔍 Filter devices…">
    <div class="tbl-wrap">
    <table id="devTable">
      <thead><tr><th>Instance ID</th><th>Class</th><th>Friendly Name</th>
        <th>Manufacturer</th><th>VID</th><th>PID</th><th>Last Modified</th></tr></thead>
      <tbody>{dev_rows}</tbody>
    </table></div>
  </section>
  <section class="block">
    <h2>🚨 Anomalies ({len(anomalies)})</h2>
    <div class="tbl-wrap">
    <table id="anomTable">
      <thead><tr><th>Risk</th><th>Type</th><th>Device</th><th>Detail</th></tr></thead>
      <tbody>{anom_rows}</tbody>
    </table></div>
  </section>
  <section class="block">
    <h2>🕒 Timeline ({len(timeline)} events — last 300 shown)</h2>
    <input class="search" oninput="filterTable(this,'tlTable')" placeholder="🔍 Filter timeline…">
    <div class="tbl-wrap">
    <table id="tlTable">
      <thead><tr><th>Timestamp</th><th>Event Type</th><th>Device</th><th>Name</th><th>Drive</th></tr></thead>
      <tbody>{tl_rows}</tbody>
    </table></div>
  </section>
</div>
<footer>OUSBTrace v1.0 &nbsp;·&nbsp; khaled.s.haddad &nbsp;·&nbsp; owlsec.org &nbsp;·&nbsp; FOR AUTHORISED FORENSIC USE ONLY</footer>
<script>
function filterTable(input,tableId){{
  var q=input.value.toLowerCase();
  document.getElementById(tableId).querySelectorAll('tbody tr').forEach(function(r){{
    r.style.display=r.textContent.toLowerCase().includes(q)?'':'none';
  }});
}}
</script>
</body></html>"""

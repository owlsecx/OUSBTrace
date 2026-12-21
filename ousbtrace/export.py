

from __future__ import annotations
from .deps import Dict, Path, csv, json, os
from .config import OUSBTraceConfig
from .html_report import generate_html_report
from .utils import err, ok, ts_compact

# ══════════════════════════════════════════════════════════════════════════════
#  EXPORT ENGINE
# ══════════════════════════════════════════════════════════════════════════════

def save_report(result: Dict, cfg: OUSBTraceConfig, hive_path: str = "") -> Dict[str, str]:
    ts_    = ts_compact()
    paths: Dict[str, str] = {}

    try:
        os.makedirs(cfg.output_dir, exist_ok=True)
    except Exception as e:
        err(f"Cannot create output dir '{cfg.output_dir}': {e}")
        return paths

    if cfg.save_json:
        p = os.path.join(cfg.output_dir, f"ousbtr_{ts_}.json")
        try:
            with open(p, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, ensure_ascii=False, default=str)
            paths["json"] = p
            ok(f"JSON  →  {p}")
        except Exception as e:
            err(f"JSON save failed: {e}")

    if cfg.save_csv and result.get("devices"):
        p = os.path.join(cfg.output_dir, f"ousbtr_{ts_}.csv")
        try:
            fields = ["instance_id","class","friendly_name","manufacturer",
                      "vid","pid","last_modified","first_install","device_desc","driver_version"]
            with open(p, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
                w.writeheader()
                w.writerows(result["devices"])
            paths["csv"] = p
            ok(f"CSV   →  {p}")
        except Exception as e:
            err(f"CSV save failed: {e}")

    if cfg.save_txt:
        p = os.path.join(cfg.output_dir, f"ousbtr_{ts_}.txt")
        try:
            meta  = result.get("meta", {})
            stats = result.get("stats", {})
            lines = [
                "╔══════════════════════════════════════════════════════════════╗",
                "║   OUSBTrace v1.0  —  USB Forensic Trace Analyzer            ║",
                "║   khaled.s.haddad  ·  owlsec.org  ·  FOR FORENSIC USE ONLY ║",
                "╚══════════════════════════════════════════════════════════════╝",
                "",
                f"Generated   : {meta.get('generated_utc','')}",
                f"Hive        : {hive_path}",
                f"SHA-256     : {meta.get('hive_sha256','')}",
                f"Control Set : {meta.get('control_set','')}",
                f"Platform    : {meta.get('platform','')}",
                "",
                "── SUMMARY ──────────────────────────────────────────────────",
                f"  Devices          : {stats.get('devices',0)}",
                f"  Mount Points     : {stats.get('mount_points',0)}",
                f"  USB Enum         : {stats.get('usb_enum',0)}",
                f"  Anomalies        : {stats.get('anomalies',0)}",
                f"  Timeline Events  : {stats.get('timeline_events',0)}",
                f"  Risk Score       : {result.get('risk_score',0):.1f}  [{result.get('severity','?')}]",
                "",
                "── RISK FACTORS ─────────────────────────────────────────────",
            ]
            for f_ in result.get("risk_factors", []):
                lines.append(f"  {f_}")
            lines += ["", "── DEVICES ──────────────────────────────────────────────────", ""]
            for d in result.get("devices", []):
                lines.append(f"  {d.get('instance_id','?')[:65]}")
                lines.append(f"    Mfg: {d.get('manufacturer','?')}   VID:{d.get('vid','')}  "
                              f"PID:{d.get('pid','')}   Last: {d.get('last_modified','?')}")
                if d.get("friendly_name"):
                    lines.append(f"    Name: {d['friendly_name']}")
                lines.append("")
            if result.get("anomalies"):
                lines += ["── ANOMALIES ─────────────────────────────────────────────────", ""]
                for a in result["anomalies"]:
                    lines.append(f"  [{a.get('risk','?')}] {a.get('type','')} — {a.get('detail','')}")
                    if a.get("device"):
                        lines.append(f"    Device: {a['device'][:65]}")
                lines.append("")
            if result.get("timeline"):
                lines += ["── TIMELINE (last 100) ───────────────────────────────────────", ""]
                for e in result["timeline"][-100:]:
                    lines.append(f"  {(e.get('timestamp') or '?')[:19]}  "
                                  f"{e.get('type','?'):<22}  {(e.get('device') or '')[:40]}")
            lines += ["", "─" * 62, "OUSBTrace v1.0  ·  khaled.s.haddad  ·  owlsec.org"]
            Path(p).write_text("\n".join(lines), encoding="utf-8")
            paths["txt"] = p
            ok(f"TXT   →  {p}")
        except Exception as e:
            err(f"TXT save failed: {e}")

    if cfg.save_html:
        p = os.path.join(cfg.output_dir, f"ousbtr_{ts_}.html")
        try:
            html_content = generate_html_report(result, hive_path)
            Path(p).write_text(html_content, encoding="utf-8")
            paths["html"] = p
            ok(f"HTML  →  {p}")
            if cfg.auto_open:
                import webbrowser
                webbrowser.open(f"file://{os.path.abspath(p)}")
        except Exception as e:
            err(f"HTML save failed: {e}")

    return paths

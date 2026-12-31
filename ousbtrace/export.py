from __future__ import annotations
from .deps import Dict, List, Path, csv, json, os
from .config import OUSBTraceConfig, VERSION
from .html_report import generate_html_report
from .utils import err, ok, ts_compact
#  EXPORT ENGINE

_FIELDS = ["friendly_name", "serial", "vid", "pid", "manufacturer", "vendor", "product", "revision", "first_install", "last_arrival", "last_removal", "last_modified",
           "drive_letters", "volume_names", "users", "class", "instance_id", "device_desc"]

def text_report(result: Dict, hive_path: str) -> str:
    meta, stats = result["meta"], result["stats"]
    lines: List[str] = [
        f"OUSBTrace {VERSION}  —  USB Forensic Trace Analyzer  ·  khaled.s.haddad  ·  owlsec.org", "=" * 78, "",
        f"Generated   : {meta['generated_utc']}",
        f"Hive        : {hive_path}",
        f"SHA-256     : {meta['hive_sha256']}",
        f"SHA-1       : {meta['hive_sha1']}",
        f"Control Set : {meta['control_set']}",
        f"Platform    : {meta['platform']}", "",
    ]
    lines += [f"NOTE: {n}" for n in result["notes"]]
    lines += ["", "── SUMMARY ──"] + [f"  {k.replace('_', ' '):<16}: {v}" for k, v in stats.items()]
    lines += [f"  risk            : {result['risk_score']:.0f}/100  [{result['severity']}]"] + [f"    {x}" for x in result["risk_factors"]]
    lines += ["", "── ANOMALIES ──"] + ([f"  [{a['risk']}] {a['type']} — {a['detail']}\n      {a['device']}" for a in result["anomalies"]] or ["  none"])
    lines += ["", "── STORAGE DEVICES ──"]
    for d in result["devices"]:
        lines.append(f"  {d['friendly_name'] or d['class']}")
        lines += [f"    {k:<14}: {', '.join(d[k]) if isinstance(d[k], list) else d[k]}" for k in _FIELDS[1:] if d.get(k)]
        lines.append("")
    lines += ["── TIMELINE ──"] + [f"  {e['timestamp'][:19]}  {e['type']:<18}  {e['device']}" + (f"  ({e['note']})" if e["note"] else "") for e in result["timeline"]]
    return "\n".join(lines) + "\n"

def write_as(kind: str, path: str, result: Dict, hive_path: str) -> bool:
    try:
        with open(path, "w", newline="" if kind == "csv" else None, encoding="utf-8-sig" if kind == "csv" else "utf-8", errors="replace") as f:
            if kind == "json":
                json.dump(result, f, indent=2, ensure_ascii=False, default=str)
            elif kind == "csv":
                w = csv.writer(f)
                w.writerow(_FIELDS)
                w.writerows([", ".join(v) if isinstance(v := d.get(k), list) else v for k in _FIELDS] for d in result["devices"])
            else:
                f.write(text_report(result, hive_path) if kind == "txt" else generate_html_report(result, hive_path))
    except OSError as e:
        err(f"{kind.upper()} not saved: {e}")
        return False
    ok(f"{kind.upper():<5} →  {path}")
    return True

def save_report(result: Dict, cfg: OUSBTraceConfig, hive_path: str = "") -> Dict[str, str]:
    """Paths of what was written."""
    paths: Dict[str, str] = {}
    folder = os.path.expanduser(cfg.output_dir)
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError as e:
        err(f"Cannot create output dir '{folder}': {e}")
        return paths
    base = os.path.join(folder, f"ousbtr_{ts_compact()}")
    stem, n = base, 1
    while any(os.path.exists(f"{stem}.{k}") for k in ("json", "csv", "txt", "html")):
        n += 1
        stem = f"{base}_{n}"
    for kind, wanted in (("json", cfg.save_json), ("csv", cfg.save_csv), ("txt", cfg.save_txt), ("html", cfg.save_html)):
        if wanted and write_as(kind, f"{stem}.{kind}", result, hive_path):
            paths[kind] = f"{stem}.{kind}"
    if cfg.auto_open and "html" in paths:
        import webbrowser
        webbrowser.open(Path(paths["html"]).resolve().as_uri())
    return paths

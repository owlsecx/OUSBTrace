

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, datetime, defaultdict, math, re, timedelta, timezone
from .vid_database import KNOWN_BAD_PID, KNOWN_BAD_VID

# ══════════════════════════════════════════════════════════════════════════════
#  USB ARTIFACT PARSER
# ══════════════════════════════════════════════════════════════════════════════

class USBArtifactParser:

    @staticmethod
    def normalize_ts(ts: Any) -> Optional[datetime]:
        if not ts:
            return None
        try:
            if isinstance(ts, (int, float)):
                ts = datetime.fromtimestamp(ts, tz=timezone.utc)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            return ts.astimezone(timezone.utc).replace(microsecond=0)
        except Exception:
            return None

    @staticmethod
    def decode_vid_pid(device_id: str) -> Tuple[Optional[str], Optional[str]]:
        try:
            up = device_id.upper()
            if "VID_" in up and "PID_" in up:
                vs = up.find("VID_") + 4
                ve = up.find("&", vs)
                vid = up[vs:ve] if ve != -1 else up[vs:vs + 4]
                ps = up.find("PID_") + 4
                pe = up.find("&", ps)
                pid = up[ps:pe] if pe != -1 else up[ps:ps + 4]
                return vid[:4], pid[:4]
        except Exception:
            pass
        return None, None

    @staticmethod
    def shannon_entropy(s: str) -> float:
        if not s:
            return 0.0
        prob = [float(s.count(c)) / len(s) for c in set(s)]
        return -sum(p * math.log2(p) for p in prob if p > 0)

    @staticmethod
    def is_suspicious_serial(serial: str) -> bool:
        if not serial:
            return False
        s = serial.strip()
        if len(s) < 4:
            return True
        if re.match(r'^[0-9a-fA-F]{1,4}$', s):
            return True
        if re.match(r'^(.)\1+$', s):
            return True
        return False

    @staticmethod
    def detect_anomalies(devices: List[Dict]) -> List[Dict]:
        anomalies: List[Dict] = []
        serial_map:  Dict[str, List[Dict]] = defaultdict(list)
        vid_pid_map: Dict[str, List[Dict]] = defaultdict(list)

        for device in devices:
            iid = device.get("instance_id", "")
            vid = device.get("vid")
            pid = device.get("pid")

            parts = iid.split("\\")
            if len(parts) >= 3:
                serial = parts[2]
                if serial and len(serial) > 2:
                    serial_map[serial].append(device)
            elif "&" in iid:
                parts2 = iid.split("&")
                if len(parts2) > 2:
                    serial_map[parts2[-1]].append(device)

            if vid and pid:
                vid_pid_map[f"{vid}:{pid}"].append(device)

            if vid in KNOWN_BAD_VID or pid in KNOWN_BAD_PID:
                anomalies.append({
                    "type":   "SUSPICIOUS_VID_PID",
                    "device": iid[:70],
                    "vid":    vid, "pid": pid,
                    "risk":   "HIGH",
                    "detail": f"VID={vid} PID={pid} — generic/placeholder identifier",
                })

            entropy = USBArtifactParser.shannon_entropy(iid)
            if entropy > 5.0:
                anomalies.append({
                    "type":    "HIGH_ENTROPY_SERIAL",
                    "device":  iid[:70],
                    "entropy": round(entropy, 3),
                    "risk":    "MEDIUM",
                    "detail":  f"Shannon entropy {entropy:.3f} — possible randomised/fake serial",
                })

            serial_raw = parts[2] if len(parts) >= 3 else ""
            if serial_raw and USBArtifactParser.is_suspicious_serial(serial_raw):
                anomalies.append({
                    "type":   "SUSPICIOUS_SERIAL_PATTERN",
                    "device": iid[:70],
                    "serial": serial_raw[:30],
                    "risk":   "MEDIUM",
                    "detail": f"Serial '{serial_raw[:20]}' matches known fake/generic pattern",
                })

            if device.get("last_modified") and device.get("first_install"):
                try:
                    last  = datetime.fromisoformat(device["last_modified"])
                    first = datetime.fromisoformat(device["first_install"])
                    if last.tzinfo is None: last  = last.replace(tzinfo=timezone.utc)
                    if first.tzinfo is None: first = first.replace(tzinfo=timezone.utc)
                    if last < first - timedelta(seconds=5):
                        anomalies.append({
                            "type":   "TIMESTAMP_ANOMALY",
                            "device": iid[:70],
                            "last":   device["last_modified"],
                            "first":  device["first_install"],
                            "risk":   "HIGH",
                            "detail": "last_seen precedes first_install — possible timestomping",
                        })
                except Exception:
                    pass

        for serial, dev_list in serial_map.items():
            if len(dev_list) > 1:
                risk = "CRITICAL" if len(dev_list) > 5 else "HIGH" if len(dev_list) > 2 else "MEDIUM"
                anomalies.append({
                    "type":   "DUPLICATE_SERIAL",
                    "serial": serial[:50],
                    "count":  len(dev_list),
                    "risk":   risk,
                    "detail": f"{len(dev_list)} devices share serial '{serial[:25]}' — cloning suspected",
                })

        for key, dev_list in vid_pid_map.items():
            if len(dev_list) > 50:
                anomalies.append({
                    "type":    "POPULAR_VID_PID",
                    "vid_pid": key,
                    "count":   len(dev_list),
                    "risk":    "LOW",
                    "detail":  f"{len(dev_list)} devices share VID:PID={key}",
                })

        return anomalies

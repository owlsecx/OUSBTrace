

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, datetime, defaultdict, platform, threading, timedelta, timezone
from .parser import USBArtifactParser
from .registry_handler import TimeoutRegistry
from .safe_iterator import SafeIterator
from .utils import _severity, now_str
from .vid_database import get_manufacturer

# ══════════════════════════════════════════════════════════════════════════════
#  USB FORENSIC ENGINE
# ══════════════════════════════════════════════════════════════════════════════

class USBForensicEngine:
    def __init__(self, registry_handler: TimeoutRegistry,
                 stop_event: threading.Event, max_devices: int = 5000):
        self.rh          = registry_handler
        self.stop_evt    = stop_event
        self.max_devices = max_devices
        self.parser      = USBArtifactParser()

    def parse_usbstor(self, reg: Any, cs: str) -> List[Dict]:
        devices: List[Dict] = []
        key = self.rh.safe_open_key(reg, f"{cs}\\Enum\\USBSTOR")
        if not key:
            return devices
        try:
            for dev_class in SafeIterator(self.rh.safe_subkeys(key), self.stop_evt):
                for instance in SafeIterator(self.rh.safe_subkeys(dev_class), self.stop_evt):
                    ts      = instance.timestamp()
                    norm_ts = self.parser.normalize_ts(ts)
                    device: Dict = {
                        "class":          dev_class.name(),
                        "instance_id":    instance.name(),
                        "last_modified":  norm_ts.isoformat() if norm_ts else None,
                        "first_install":  None,
                        "friendly_name":  None,
                        "parent_id":      None,
                        "service":        None,
                        "device_desc":    None,
                        "mfg":            None,
                        "vid":            None,
                        "pid":            None,
                        "manufacturer":   None,
                        "driver_date":    None,
                        "driver_version": None,
                    }
                    val_map = {
                        "FriendlyName":    "friendly_name",
                        "ParentIdPrefix":  "parent_id",
                        "Service":         "service",
                        "DeviceDesc":      "device_desc",
                        "Mfg":             "mfg",
                        "DriverDate":      "driver_date",
                        "DriverVersion":   "driver_version",
                    }
                    for vname, dkey in val_map.items():
                        try:
                            val = instance.value(vname)
                            if val:
                                device[dkey] = str(val.value())
                        except Exception:
                            pass

                    vid, pid = self.parser.decode_vid_pid(device["instance_id"])
                    device["vid"]          = vid
                    device["pid"]          = pid
                    device["manufacturer"] = get_manufacturer(vid) if vid else None
                    devices.append(device)
                    if len(devices) >= self.max_devices:
                        return devices
        except TimeoutError:
            pass
        return devices

    def parse_mounted_devices(self, reg: Any, cs: str) -> List[Dict]:
        mounted: List[Dict] = []
        key = None
        for path in (f"{cs}\\MountedDevices", "MountedDevices"):
            key = self.rh.safe_open_key(reg, path)
            if key:
                break
        if not key:
            return mounted
        try:
            for value in SafeIterator(self.rh.safe_values(key), self.stop_evt):
                name         = value.name()
                raw_val      = value.value()
                drive_letter = name[12:] if name.startswith("\\DosDevices\\") else None
                volume_guid  = name if name.startswith("\\??\\Volume") else None
                device_sig   = None
                raw_type     = "binary"

                if isinstance(raw_val, bytes):
                    if len(raw_val) >= 18:
                        try:
                            device_sig = raw_val[8:16].hex()
                        except Exception:
                            pass
                    raw_type    = "disk_signature" if len(raw_val) == 12 else "volume_guid"
                    display_val = (raw_val[:32].hex() + "…" if len(raw_val) > 32
                                   else raw_val.hex())
                else:
                    display_val = str(raw_val)[:100]

                ts = None
                try:
                    ts_raw = key.timestamp()
                    if ts_raw:
                        ts = self.parser.normalize_ts(ts_raw)
                except Exception:
                    pass

                mounted.append({
                    "name":             name,
                    "value":            display_val,
                    "raw_type":         raw_type,
                    "drive_letter":     drive_letter,
                    "volume_guid":      volume_guid,
                    "device_signature": device_sig,
                    "last_write":       ts.isoformat() if ts else None,
                })
                if len(mounted) >= self.max_devices:
                    break
        except TimeoutError:
            pass
        return mounted

    def parse_enum_usb(self, reg: Any, cs: str) -> List[Dict]:
        usb: List[Dict] = []
        key = self.rh.safe_open_key(reg, f"{cs}\\Enum\\USB")
        if not key:
            return usb
        try:
            for vid_key in SafeIterator(self.rh.safe_subkeys(key), self.stop_evt):
                for dev in SafeIterator(self.rh.safe_subkeys(vid_key), self.stop_evt):
                    device: Dict = {
                        "vid_pid":        vid_key.name(),
                        "instance":       dev.name(),
                        "last_modified":  dev.timestamp().isoformat() if dev.timestamp() else None,
                        "compatible_ids": [],
                        "hardware_ids":   [],
                        "device_class":   None,
                        "device_desc":    None,
                    }
                    for attr, key_name in (
                        ("compatible_ids", "CompatibleIDs"),
                        ("hardware_ids",   "HardwareIDs"),
                        ("device_class",   "Class"),
                        ("device_desc",    "DeviceDesc"),
                    ):
                        try:
                            val = dev.value(key_name)
                            if val:
                                v = val.value()
                                if isinstance(v, list):
                                    device[attr] = [str(x) for x in v]
                                else:
                                    if isinstance(device[attr], list):
                                        device[attr] = [str(v)]
                                    else:
                                        device[attr] = str(v)
                        except Exception:
                            pass
                    usb.append(device)
                    if len(usb) >= self.max_devices:
                        return usb
        except TimeoutError:
            pass
        return usb

    def parse_ntuser_hive(self, reg: Any, user_sid: str) -> Dict:
        result: Dict = {"sid": user_sid, "recent_docs": [], "mount_points": []}
        recent = self.rh.safe_open_key(
            reg, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs")
        if recent:
            for value in self.rh.safe_values(recent)[:50]:
                if isinstance(value.value(), bytes):
                    try:
                        result["recent_docs"].append({
                            "name": value.name(),
                            "data": value.value()[:32].hex(),
                        })
                    except Exception:
                        pass
        mp_key = self.rh.safe_open_key(
            reg, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2")
        if mp_key:
            for subkey in self.rh.safe_subkeys(mp_key)[:100]:
                if "{" in subkey.name():
                    ts_raw = subkey.timestamp()
                    ts     = self.parser.normalize_ts(ts_raw)
                    result["mount_points"].append({
                        "volume":     subkey.name(),
                        "last_write": ts.isoformat() if ts else None,
                    })
        return result

    def calculate_risk_score(
        self,
        devices:     List[Dict],
        mounted:     List[Dict],
        usb_devices: List[Dict],
        anomalies:   List[Dict],
    ) -> Tuple[float, str, List[str]]:
        score   = 0.0
        factors: List[str] = []

        ds = min(len(devices) * 1.5, 30)
        score += ds
        if ds > 0:
            factors.append(f"Device count: {len(devices)}  (+{ds:.1f})")

        ms = min(len(mounted) * 1.2, 25)
        score += ms
        if ms > 0:
            factors.append(f"Mount points: {len(mounted)}  (+{ms:.1f})")

        disc = abs(len(usb_devices) - len(devices))
        ds2  = min(disc * 2.0, 30)
        score += ds2
        if ds2 > 0:
            factors.append(f"Registry discrepancy USBSTOR vs Enum\\USB: {disc}  (+{ds2:.1f})")

        a_score = 0.0
        acounts: Dict[str, int] = defaultdict(int)
        for a in anomalies:
            risk = a.get("risk", "LOW")
            pts  = {"CRITICAL": 60, "HIGH": 40, "MEDIUM": 25, "LOW": 10}.get(risk, 10)
            a_score += pts
            acounts[risk] += 1
        a_score = min(a_score, 60)
        score  += a_score
        if a_score > 0:
            summary = ", ".join(f"{v} {k}" for k, v in sorted(acounts.items()))
            factors.append(f"Anomalies ({summary}):  (+{a_score:.1f})")

        recent_pts = 0.0
        now_utc    = datetime.now(timezone.utc)
        d30        = now_utc - timedelta(days=30)
        d90        = now_utc - timedelta(days=90)
        for device in devices:
            if device.get("last_modified"):
                try:
                    ts = datetime.fromisoformat(device["last_modified"])
                    if ts.tzinfo is None: ts = ts.replace(tzinfo=timezone.utc)
                    if ts > d30:   recent_pts += 3
                    elif ts > d90: recent_pts += 1
                except Exception:
                    pass
        r_score = min(recent_pts, 25)
        score  += r_score
        if r_score > 0:
            factors.append(f"Recent activity bonus:  (+{r_score:.1f})")

        score = min(100.0, max(0.0, score))
        sev   = _severity(score)
        return round(score, 1), sev, factors

    def build_timeline(self, devices: List[Dict], mounted: List[Dict]) -> List[Dict]:
        events: List[Dict] = []
        for d in devices:
            if d.get("last_modified"):
                events.append({
                    "timestamp":     d["last_modified"],
                    "type":          "DEVICE_LAST_SEEN",
                    "device":        d["instance_id"][:70],
                    "friendly_name": d.get("friendly_name", ""),
                    "manufacturer":  d.get("manufacturer", ""),
                    "vid_pid":       f"{d.get('vid','')}:{d.get('pid','')}",
                })
            if d.get("first_install"):
                events.append({
                    "timestamp":     d["first_install"],
                    "type":          "FIRST_INSTALL",
                    "device":        d["instance_id"][:70],
                    "friendly_name": d.get("friendly_name", ""),
                    "manufacturer":  d.get("manufacturer", ""),
                    "vid_pid":       f"{d.get('vid','')}:{d.get('pid','')}",
                })
        for m in mounted:
            if m.get("last_write"):
                events.append({
                    "timestamp":    m["last_write"],
                    "type":         "MOUNT_POINT",
                    "device":       m.get("volume_guid") or m.get("name", ""),
                    "drive_letter": m.get("drive_letter", ""),
                })
        events.sort(key=lambda x: x.get("timestamp", ""))
        return events

    def compare_control_sets(self, reg: Any, cs1: str, cs2: str) -> Dict:
        changes: Dict = {"added": [], "removed": [], "modified": [], "cs1": cs1, "cs2": cs2}
        try:
            d1 = self.parse_usbstor(reg, cs1)
            d2 = self.parse_usbstor(reg, cs2)
            ids1 = {d["instance_id"] for d in d1}
            ids2 = {d["instance_id"] for d in d2}
            changes["added"]   = sorted(ids2 - ids1)[:200]
            changes["removed"] = sorted(ids1 - ids2)[:200]
            m1 = {d["instance_id"]: d for d in d1}
            m2 = {d["instance_id"]: d for d in d2}
            for did in (ids1 & ids2):
                if m1[did].get("last_modified") != m2[did].get("last_modified"):
                    changes["modified"].append({
                        "id":     did[:70],
                        "ts_cs1": m1[did].get("last_modified"),
                        "ts_cs2": m2[did].get("last_modified"),
                    })
            changes["modified"] = changes["modified"][:200]
        except Exception as e:
            changes["error"] = str(e)
        return changes

    def analyze(self, reg: Any, cs: str,
                user_hives: Optional[Dict[str, Any]] = None,
                hive_path: str = "", hive_sha256: str = "") -> Dict:
        devices   = self.parse_usbstor(reg, cs)
        if self.stop_evt.is_set(): return {}
        mounted   = self.parse_mounted_devices(reg, cs)
        if self.stop_evt.is_set(): return {}
        usb_enum  = self.parse_enum_usb(reg, cs)
        if self.stop_evt.is_set(): return {}
        anomalies = self.parser.detect_anomalies(devices)
        timeline  = self.build_timeline(devices, mounted)
        risk, sev, factors = self.calculate_risk_score(devices, mounted, usb_enum, anomalies)

        user_activity: List[Dict] = []
        if user_hives:
            for sid, ureg in user_hives.items():
                user_activity.append(self.parse_ntuser_hive(ureg, sid))

        return {
            "devices":       devices,
            "mounted":       mounted,
            "usb_enum":      usb_enum,
            "anomalies":     anomalies,
            "timeline":      timeline,
            "user_activity": user_activity,
            "risk_score":    risk,
            "severity":      sev,
            "risk_factors":  factors,
            "meta": {
                "tool":          "OUSBTrace v1.0",
                "developer":     "khaled.s.haddad",
                "website":       "owlsec.org",
                "generated_utc": now_str(utc=True),
                "hive_path":     hive_path,
                "hive_sha256":   hive_sha256,
                "control_set":   cs,
                "platform":      platform.platform(),
                "python":        platform.python_version(),
            },
            "stats": {
                "devices":         len(devices),
                "mount_points":    len(mounted),
                "usb_enum":        len(usb_enum),
                "anomalies":       len(anomalies),
                "timeline_events": len(timeline),
                "user_hives":      len(user_activity),
            },
        }

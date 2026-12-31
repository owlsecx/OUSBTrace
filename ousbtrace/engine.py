from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, datetime, platform, re, struct
from .config import VERSION
from .parser import USBArtifactParser
from .regf import Hive, HiveError, Key, filetime
from .utils import _severity, now_str
from .vid_database import get_manufacturer
#  USB FORENSIC ENGINE

# times Windows keeps for every device (Windows 7 and later)
_TIMES = {"0064": "install_date", "0065": "first_install", "0066": "last_arrival", "0067": "last_removal"}

_TIME_KEY = "{83da6326-97a6-4088-9453-a1923f573b29}"

def _iso(when: Optional[datetime]) -> Optional[str]:
    return when.isoformat() if when else None

def _child(key: Optional[Key], name: str) -> Optional[Key]:
    return next((k for k in key.subkeys() if k.name.lower() == name.lower()), None) if key else None

def _device_times(instance: Key) -> Dict[str, Optional[str]]:
    out: Dict[str, Optional[str]] = {v: None for v in _TIMES.values()}
    block = _child(_child(instance, "Properties"), _TIME_KEY)
    for prop in block.subkeys() if block else []:
        field = _TIMES.get(prop.name.lower()[-4:])
        if not field:
            continue
        # the value lies in the key itself, in Windows 7 one level below as "Data"
        places = [prop.values().get("")] + [k.values().get("Data") for k in prop.subkeys()]
        raw = next((v[1] for v in places if v and len(v[1]) == 8), None)
        if raw:
            out[field] = _iso(filetime(struct.unpack("<Q", raw)[0]))
    return out

class USBForensicEngine:
    def __init__(self) -> None:
        self.parser = USBArtifactParser()

    def parse_enum_usb(self, hive: Hive, cs: str) -> List[Dict]:
        usb: List[Dict] = []
        key = hive.open(f"{cs}\\Enum\\USB")
        for model in key.subkeys() if key else []:
            vid, pid = self.parser.decode_vid_pid(model.name)
            for dev in model.subkeys():
                serial, real = self.parser.split_instance(dev.name)
                usb.append({
                    "vid_pid":        model.name,
                    "vid":            vid,
                    "pid":            pid,
                    "manufacturer":   get_manufacturer(vid) if vid else None,
                    "instance":       dev.name,
                    "serial":         serial if real else None,
                    "last_modified":  _iso(dev.wrote),
                    "device_desc":    _clean(dev.text("DeviceDesc")),
                    "friendly_name":  _clean(dev.text("FriendlyName")),
                    "service":        dev.text("Service"),
                    "device_class":   dev.text("Class"),
                    "parent_id":      dev.text("ParentIdPrefix"),
                    "hardware_ids":   (dev.text("HardwareID") or "").split("; "),
                    "compatible_ids": (dev.text("CompatibleIDs") or "").split("; "),
                    **_device_times(dev),
                })
        return usb

    def parse_usbstor(self, hive: Hive, cs: str, usb: Optional[List[Dict]] = None) -> List[Dict]:
        """Storage devices. Their VID and PID stand only under Enum\\USB, in the
        entry with the same serial number (or the parent id Windows made up)."""
        usb = self.parse_enum_usb(hive, cs) if usb is None else usb
        by_serial = {str(u["serial"]).upper(): u for u in usb if u["serial"]}
        by_parent = {str(u["parent_id"]).upper(): u for u in usb if u["parent_id"]}
        devices: List[Dict] = []
        key = hive.open(f"{cs}\\Enum\\USBSTOR")
        for dev_class in key.subkeys() if key else []:
            for instance in dev_class.subkeys():
                serial, real = self.parser.split_instance(instance.name)
                parent = by_serial.get(serial.upper(), {}) if real else by_parent.get(instance.name.upper()) or by_parent.get(serial.upper(), {})
                name = re.match(r"(?i)([^&]+)&Ven_([^&]*)&Prod_([^&]*)(?:&Rev_(.*))?", dev_class.name)
                devices.append({
                    "class":          dev_class.name,
                    "instance_id":    instance.name,
                    "serial":         serial if real else None,
                    "has_serial":     real,
                    "vendor":         name.group(2).replace("_", " ").strip() if name else None,
                    "product":        name.group(3).replace("_", " ").strip() if name else None,
                    "revision":       name.group(4) if name else None,
                    "friendly_name":  _clean(instance.text("FriendlyName")),
                    "device_desc":    _clean(instance.text("DeviceDesc")),
                    "mfg":            _clean(instance.text("Mfg")),
                    "service":        instance.text("Service"),
                    "parent_id":      instance.text("ParentIdPrefix"),
                    "vid":            parent.get("vid"),
                    "pid":            parent.get("pid"),
                    "manufacturer":   parent.get("manufacturer"),
                    "last_modified":  _iso(instance.wrote),
                    "volume_names":   [],
                    "drive_letters":  [],
                    "users":          [],
                    **_device_times(instance),
                })
        return devices

    def parse_mounted_devices(self, hive: Hive) -> List[Dict]:
        mounted: List[Dict] = []
        key = hive.open("MountedDevices")
        for name, (_, raw) in key.values().items() if key else []:
            entry: Dict[str, Any] = {
                "name":         name,
                "drive_letter": name[12:] if name.startswith("\\DosDevices\\") else None,
                "volume_guid":  name[name.index("{"):] if "Volume{" in name else None,
                "raw_type":     "unknown",
                "device":       None,
                "value":        raw.hex(),
            }
            text = raw.decode("utf-16-le", "replace") if len(raw) % 2 == 0 else ""
            if len(raw) == 12:
                sign, offset = struct.unpack("<IQ", raw)
                entry.update(raw_type="MBR disk", value=f"disk signature {sign:08x}, partition at byte {offset}")
            elif raw[:8] == b"DMIO:ID:" and len(raw) == 24:
                a, b, c = struct.unpack_from("<IHH", raw, 8)
                entry.update(raw_type="GPT partition", value=f"{a:08x}-{b:04x}-{c:04x}-{raw[16:18].hex()}-{raw[18:24].hex()}")
            elif text.startswith(("_??_", "\\??\\")):
                entry.update(raw_type="device", value=text.rstrip("\0"), device=_device_in(text))
            mounted.append(entry)
        return mounted

    def parse_ntuser_hive(self, hive: Hive, path: str) -> Dict:
        """Volumes this user has opened in the Explorer."""
        key = hive.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2")
        points = [{"volume": k.name, "last_write": _iso(k.wrote)} for k in (key.subkeys() if key else []) if "{" in k.name or k.name.startswith("##")]
        return {"hive": path, "user": Path(path).resolve().parent.name, "mount_points": points, "found": key is not None}

    def parse_portable_devices(self, hive: Hive) -> List[Dict]:
        """Names of volumes: SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices"""
        key = hive.open("Microsoft\\Windows Portable Devices\\Devices")
        return [{"device": k.name, "name": k.text("FriendlyName") or "", "last_write": _iso(k.wrote)} for k in (key.subkeys() if key else [])]

    def parse_setupapi(self, path: str) -> List[Dict]:
        """First connection of devices, in the local time of that computer."""
        try:
            raw = Path(path).read_bytes()
        except OSError as e:
            raise HiveError(f"{path}: {e.strerror or e}") from e
        text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
        found = re.findall(r">>>\s+\[Device Install[^\]]*? - ((?:USBSTOR|USB|SCSI)\\[^\]]+)\]\s*[\r\n]+>>>\s+Section start (\d{4})/(\d\d)/(\d\d) (\d\d:\d\d:\d\d)", text, re.I)
        if not found and "Device Install" not in text and "[SetupAPI Log]" not in text and ">>>" not in text:
            raise HiveError(f"{path} is no SetupAPI log")
        return [{"device": dev, "local_time": f"{y}-{m}-{d}T{t}"} for dev, y, m, d, t in found]

    @staticmethod
    def calculate_risk_score(devices: List[Dict], anomalies: List[Dict]) -> Tuple[float, str, List[str]]:
        """Only what is unusual counts; using many devices is no risk."""
        points  = {"CRITICAL": 60, "HIGH": 40, "MEDIUM": 15, "LOW": 3}
        score   = 0
        factors = []
        for risk, value in points.items():
            n = sum(1 for a in anomalies if a["risk"] == risk)
            if n:
                part = min(n * value, 60 if risk in ("CRITICAL", "HIGH") else 30 if risk == "MEDIUM" else 10)
                score += part
                factors.append(f"{n} {risk} anomal{'y' if n == 1 else 'ies'}  (+{part})")
        score = min(score, 100)
        return float(score), _severity(score), factors or [f"{len(devices)} devices, nothing unusual"]

    def build_timeline(self, result: Dict) -> List[Dict]:
        events: List[Dict] = []

        def add(when: Optional[str], kind: str, device: str, name: Optional[str] = "", drive: str = "", note: str = "") -> None:
            if when:
                events.append({"timestamp": when, "type": kind, "device": device, "friendly_name": name or "", "drive_letter": drive, "note": note})

        for d in result["devices"]:
            drive = ", ".join(d["drive_letters"])
            for field, kind in (("first_install", "FIRST_INSTALL"), ("last_arrival", "LAST_CONNECTED"), ("last_removal", "LAST_REMOVED"), ("last_modified", "KEY_WRITTEN")):
                add(d.get(field), kind, d["instance_id"], d.get("friendly_name"), drive, "Windows also writes keys during updates" if kind == "KEY_WRITTEN" else "")
        for user in result["user_activity"]:
            for m in user["mount_points"]:
                add(m["last_write"], "OPENED_BY_USER", m.get("device") or m["volume"], "", m.get("drive_letter") or "", f"user {user['user']}")
        for s in result["setupapi"]:
            add(s["local_time"], "SETUPAPI_INSTALL", s["device"], note="local time of that computer")
        events.sort(key=lambda e: e["timestamp"])
        return events

    def compare_control_sets(self, hive: Hive, cs1: str, cs2: str) -> Dict:
        old, new = ({f"{d['class']}\\{d['instance_id']}": d for d in self.parse_usbstor(hive, cs)} for cs in (cs1, cs2))
        fields = ("last_modified", "first_install", "last_arrival", "last_removal", "friendly_name")
        modified = []
        for name in sorted(old.keys() & new.keys()):
            what = {f: [old[name][f], new[name][f]] for f in fields if old[name][f] != new[name][f]}
            if what:
                modified.append({"id": name, "changes": what})
        return {"cs1": cs1, "cs2": cs2, "added": sorted(new.keys() - old.keys()), "removed": sorted(old.keys() - new.keys()), "modified": modified}

    def analyze(self, hive: Hive, cs: str, hive_path: str = "", hashes: Optional[Dict[str, str]] = None, ntuser: Optional[List[str]] = None,
                software: str = "", setupapi: str = "") -> Dict:
        notes: List[str] = []
        usb     = self.parse_enum_usb(hive, cs)
        devices = self.parse_usbstor(hive, cs, usb)
        mounted = self.parse_mounted_devices(hive)
        result: Dict[str, Any] = {"devices": devices, "mounted": mounted, "usb_enum": usb, "user_activity": [], "volume_names": [], "setupapi": []}
        by_id = {d["instance_id"].upper(): d for d in devices}

        for m in mounted:
            d = by_id.get((m["device"] or "").upper())
            if d and m["drive_letter"]:
                d["drive_letters"].append(m["drive_letter"])
        guids = {m["volume_guid"].lower(): m for m in mounted if m["volume_guid"]}
        for path in ntuser or []:
            user = self._other(path, notes, self.parse_ntuser_hive)
            if user:
                if not user["found"]:
                    notes.append(f"{path}: no MountPoints2 in this hive")
                for point in user["mount_points"]:
                    m = guids.get(point["volume"].lower())
                    if m and m["device"]:
                        point["device"] = m["device"]
                        d = by_id.get(m["device"].upper())
                        if d and user["user"] not in d["users"]:
                            d["users"].append(user["user"])
                result["user_activity"].append(user)
        if software:
            result["volume_names"] = self._other(software, notes, lambda h, _: self.parse_portable_devices(h)) or []
            for v in result["volume_names"]:
                d = by_id.get((_device_in(v["device"]) or "").upper())
                if d and v["name"]:
                    d["volume_names"].append(v["name"])
        if setupapi:
            try:
                result["setupapi"] = self.parse_setupapi(setupapi)
            except HiveError as e:
                notes.append(str(e))
        if hive.dirty:
            notes.append("the hive was not closed cleanly: the newest changes are only in its .LOG1/.LOG2 files and are not part of this result")
        if hive.damaged:
            notes.append(f"{hive.damaged} damaged place(s) in the hive were skipped")

        result["anomalies"] = self.parser.detect_anomalies(devices, bool(usb))
        result["timeline"]  = self.build_timeline(result)
        result["risk_score"], result["severity"], result["risk_factors"] = self.calculate_risk_score(devices, result["anomalies"])
        result["notes"] = notes
        result["meta"]  = {
            "tool":          f"OUSBTrace {VERSION}",
            "developer":     "khaled.s.haddad",
            "website":       "owlsec.org",
            "generated_utc": now_str(utc=True),
            "hive_path":     hive_path,
            "hive_sha256":   (hashes or {}).get("sha256", ""),
            "hive_sha1":     (hashes or {}).get("sha1", ""),
            "control_set":   cs,
            "platform":      platform.platform(),
            "python":        platform.python_version(),
        }
        result["stats"] = {
            "devices":         len(devices),
            "mount_points":    len(mounted),
            "usb_enum":        len(usb),
            "anomalies":       len(result["anomalies"]),
            "timeline_events": len(result["timeline"]),
            "user_hives":      len(result["user_activity"]),
        }
        return result

    @staticmethod
    def _other(path: str, notes: List[str], read: Any) -> Any:
        try:
            hive = Hive(path)
        except HiveError as e:
            notes.append(str(e))
            return None
        if hive.dirty:
            notes.append(f"{path}: not closed cleanly, the newest changes are only in its .LOG files")
        return read(hive, path)

def _clean(text: Optional[str]) -> Optional[str]:
    """'@disk.inf,%disk_devdesc%;Disk drive' is shown as 'Disk drive'."""
    return text.rsplit(";", 1)[-1] if text and text.startswith("@") else text

def _device_in(text: str) -> Optional[str]:
    """Instance id in "…USBSTOR#Disk&Ven_…#SERIAL&0#{guid}"."""
    m = re.search(r"USBSTOR#[^#]+#([^#]+)#", text, re.I)
    return m.group(1) if m else None

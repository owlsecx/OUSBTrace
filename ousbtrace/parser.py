from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, datetime, defaultdict, math, re, timedelta
from .vid_database import KNOWN_BAD_PID, KNOWN_BAD_VID
#  USB ARTIFACT PARSER

_GENERIC = {"0123456789ABCDEF", "0123456789", "1234567890", "123456789ABC", "12345678", "123456789", "123456789012", "000000000000", "DEADBEEF"}

class USBArtifactParser:

    @staticmethod
    def split_instance(instance_id: str) -> Tuple[str, bool]:
        """(serial, does it come from the device?). Windows makes up an id with
        "&" as its second character for a device without a serial number."""
        own = len(instance_id) > 1 and instance_id[1] == "&"
        return re.sub(r"&\d+$", "", instance_id), not own and bool(instance_id)

    @staticmethod
    def decode_vid_pid(device_id: str) -> Tuple[Optional[str], Optional[str]]:
        m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", device_id.upper())
        return (m.group(1), m.group(2)) if m else (None, None)

    @staticmethod
    def shannon_entropy(s: str) -> float:
        return -sum(s.count(c) / len(s) * math.log2(s.count(c) / len(s)) for c in set(s)) + 0.0 if s else 0.0

    @staticmethod
    def is_suspicious_serial(serial: str) -> bool:
        s = serial.strip().upper()
        return bool(s) and (len(s) < 5 or re.fullmatch(r"(.)\1+", s) is not None or s in _GENERIC)

    @staticmethod
    def detect_anomalies(devices: List[Dict], usb_known: bool = False) -> List[Dict]:
        """usb_known: the hive has entries under Enum\\USB to compare with."""
        anomalies: List[Dict] = []

        def add(kind: str, risk: str, detail: str, device: str = "", **more: Any) -> None:
            anomalies.append({"type": kind, "risk": risk, "device": device, "detail": detail, **more})

        serials: Dict[str, List[Dict]] = defaultdict(list)
        models:  Dict[str, List[Dict]] = defaultdict(list)
        for d in devices:
            iid, serial, vid, pid = d.get("instance_id", ""), d.get("serial") or "", d.get("vid"), d.get("pid")
            if d.get("has_serial"):
                serials[serial.upper()].append(d)
                if USBArtifactParser.is_suspicious_serial(serial):
                    add("GENERIC_SERIAL", "LOW", f"serial '{serial}' is no unique one; cheap devices share it", iid, serial=serial)
                entropy = USBArtifactParser.shannon_entropy(serial)
                if entropy > 4.5:
                    add("HIGH_ENTROPY_SERIAL", "LOW", f"Shannon entropy {entropy:.2f} — unusually random serial", iid, entropy=round(entropy, 2))
                if usb_known and not vid and not d.get("bus"):
                    add("NO_USB_ENTRY", "MEDIUM", "no entry with this serial under Enum\\USB — cleaned, damaged or edited", iid, serial=serial)
            if vid and pid:
                models[f"{vid}:{pid}"].append(d)
            if vid in KNOWN_BAD_VID or pid in KNOWN_BAD_PID:
                add("SUSPICIOUS_VID_PID", "HIGH", f"VID={vid} PID={pid} — generic/placeholder identifier", iid, vid=vid, pid=pid)
            first, last = d.get("first_install"), d.get("last_arrival")
            if first and last and datetime.fromisoformat(last) < datetime.fromisoformat(first) - timedelta(seconds=5):
                add("TIMESTAMP_ANOMALY", "HIGH", "last connected before it was installed — clock changed or times edited", iid, first=first, last=last)

        for serial, same in serials.items():
            kinds = sorted({str(d.get("class")) for d in same})
            if len(kinds) > 1:                  # one device has one maker and model
                add("DUPLICATE_SERIAL", "HIGH" if len(kinds) > 2 else "MEDIUM", f"{len(kinds)} different models share serial '{serial}' — cloned or generic", kinds[0], serial=serial, count=len(kinds), models=kinds)
        for key, same in models.items():
            if len(same) > 50:
                add("POPULAR_VID_PID", "LOW", f"{len(same)} devices share VID:PID={key}", key, count=len(same))
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        return sorted(anomalies, key=lambda a: order[a["risk"]])

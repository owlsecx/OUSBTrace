

from __future__ import annotations

from .deps import Path, json, sys, threading
from .engine import USBForensicEngine
from .parser import USBArtifactParser
from .registry_handler import TimeoutRegistry
from .ui import C, clr
from .utils import _severity, err, ok
from .vid_database import KNOWN_BAD_VID, get_manufacturer
from .deps import signal, sys
from .help import show_help
from .logging import _log
from .menu import main_menu
from .print_helpers import banner

# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════


def run_self_test() -> int:
    """Offline USB registry-forensics self-test. No hive / no root.
    Distinct from ORisk (live USB Threat Guardian)."""
    import tempfile, shutil as _sh
    sandbox = Path(tempfile.mkdtemp(prefix="ousbtrace_selftest_", dir="/tmp"))
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        mark = clr("[ OK ]", C.GREEN) if cond else clr("[FAIL]", C.RED)
        print(f"  {mark} {name}")
        if cond: passed += 1
        else:    failed += 1
    print(clr("  OUSBTrace Self-Test  (offline / sandboxed)", C.CYAN + C.BOLD))
    print(clr("  Scope: Windows hive USB history — NOT live USB threat guarding (ORisk)", C.DIM))
    try:
        check("severity thresholds", _severity(80) == "CRITICAL" and _severity(10) == "INFO")
        check("VID DB resolves Kingston", get_manufacturer("0951") == "Kingston Technology")
        check("KNOWN_BAD_VID flags 0000", "0000" in KNOWN_BAD_VID)

        vid, pid = USBArtifactParser.decode_vid_pid(r"USB\VID_0781&PID_5567\SERIAL123")
        check("decode_vid_pid SanDisk", vid == "0781" and pid == "5567")
        check("suspicious serial short hex", USBArtifactParser.is_suspicious_serial("AB") is True)
        check("normal serial accepted", USBArtifactParser.is_suspicious_serial("KingstonSerial99") is False)

        devices = [
            {"instance_id": r"Disk&Ven_SanDisk&Prod_Cruzer\SERIALAAA",
             "vid": "0781", "pid": "5567", "friendly_name": "SanDisk",
             "last_modified": "2026-09-01T12:00:00+00:00",
             "first_install": "2026-01-01T12:00:00+00:00", "manufacturer": "SanDisk"},
            {"instance_id": r"Disk&Ven_Evil&Prod_Clone\SERIALAAA",
             "vid": "0000", "pid": "FFFF", "friendly_name": "Clone",
             "last_modified": "2026-08-01T12:00:00+00:00",
             "first_install": "2026-08-02T12:00:00+00:00", "manufacturer": "Unknown"},
            {"instance_id": r"Disk&Ven_Evil2&Prod_Clone\SERIALAAA",
             "vid": "1234", "pid": "1234", "friendly_name": "Clone2",
             "last_modified": "2026-07-01T12:00:00+00:00",
             "first_install": "2026-07-02T12:00:00+00:00", "manufacturer": "Unknown"},
        ]
        anomalies = USBArtifactParser.detect_anomalies(devices)
        types = {a["type"] for a in anomalies}
        check("detects SUSPICIOUS_VID_PID", "SUSPICIOUS_VID_PID" in types)
        check("detects DUPLICATE_SERIAL", "DUPLICATE_SERIAL" in types)
        check("detects TIMESTAMP_ANOMALY", "TIMESTAMP_ANOMALY" in types)

        eng = USBForensicEngine(TimeoutRegistry(timeout=5), threading.Event())
        score, sev, factors = eng.calculate_risk_score(devices, [], devices, anomalies)
        check(f"risk score computed ({score}/{sev})", isinstance(score, float) and score > 0)
        check("risk factors non-empty", len(factors) > 0)

        out = sandbox / "selftest.json"
        out.write_text(json.dumps({"score": score, "sev": sev, "anomalies": len(anomalies)}), encoding="utf-8")
        check("sandbox artifact written", out.is_file())
    except Exception as e:
        err(f"Self-test crashed: {e}")
        failed += 1
    finally:
        try: _sh.rmtree(sandbox, ignore_errors=True)
        except Exception: pass
    if failed == 0:
        ok(f"ALL {passed} CHECKS PASSED — USB hive forensics healthy.")
        return 0
    err(f"{failed} FAILED, {passed} passed.")
    return 1


def _sigint_handler(sig, frame):
    print(clr("\n\n  [!]  Interrupted — owlsec.org  🦉\n", C.ORANGE))
    sys.exit(0)



def main_guard():
    signal.signal(signal.SIGINT, _sigint_handler)
    if sys.version_info < (3, 8):
        print("OUSBTrace requires Python 3.8 or newer.")
        sys.exit(1)
    try:
        if len(sys.argv) > 1 and sys.argv[1] in ("--self-test", "-T"):
            banner(); sys.exit(run_self_test())
        if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
            banner(); show_help(); sys.exit(0)
        main_menu()
    except KeyboardInterrupt:
        print(clr("\n\n  [✔]  Terminated  ·  owlsec.org  🦉\n", C.YELLOW))
    except SystemExit:
        pass
    except Exception as e:
        print(clr(f"\n  [✘]  Fatal: {e}", C.RED))
        _log.exception("Fatal")
        sys.exit(1)

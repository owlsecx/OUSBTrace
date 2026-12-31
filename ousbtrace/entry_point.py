from __future__ import annotations

from .deps import Dict, List, argparse, contextlib, datetime, json, os, struct, sys, tempfile
from .config import VERSION, _CFG
from .engine import USBForensicEngine
from .export import save_report, write_as
from .help import show_help
from .interactive import show_result, trace
from .interrupt import single_interrupt
from .menu import main_menu
from .parser import USBArtifactParser
from .print_helpers import banner
from .regf import Hive, HiveError
from .ui import C, clr
from .utils import err, ok
from .vid_database import get_manufacturer
#  ENTRY POINT

def run_self_test() -> int:
    """Tries the parts of the analysis on small samples with a known answer."""
    results: List[bool] = []

    def check(name: str, good: bool) -> None:
        results.append(bool(good))
        print(f"  {clr('[ OK ]', C.GREEN) if good else clr('[FAIL]', C.RED)} {name}")

    p = USBArtifactParser
    print(clr("  OUSBTrace Self-Test  (samples with a known answer)", C.CYAN + C.BOLD))
    check("VID and PID are read", p.decode_vid_pid("VID_0781&PID_5567") == ("0781", "5567") and get_manufacturer("0951") == "Kingston Technology")
    check("a serial from the device is told from one Windows made up", p.split_instance("4C5300&0") == ("4C5300", True) and p.split_instance("7&2f3a&0&1") == ("7&2f3a&0", False))

    def device(model: str, serial: str, **more: object) -> Dict:
        return {"class": model, "instance_id": f"{serial}&0", "serial": serial, "has_serial": True, "vid": "0781", "pid": "5567", **more}

    normal = [device("Disk&Ven_A", "4C530001"), device("Disk&Ven_B", "AA00112233"), {**device("Disk&Ven_C", "7&1&0"), "has_serial": False}, {**device("Disk&Ven_D", "7&2&0"), "has_serial": False}]
    check("ordinary devices have no anomaly and no risk", not p.detect_anomalies(normal, True) and USBForensicEngine.calculate_risk_score(normal, [])[0] == 0)
    odd = [device("Disk&Ven_A", "S1234567"), device("Disk&Ven_B", "S1234567"), device("Disk&Ven_C", "X7654321", vid="0000"), device("Disk&Ven_D", "Y7654321", vid=None),
           device("Disk&Ven_E", "Z7654321", first_install="2026-05-02T00:00:00+00:00", last_arrival="2026-05-01T00:00:00+00:00")]
    kinds = {a["type"] for a in p.detect_anomalies(odd, True)}
    check("odd ones are found", kinds == {"DUPLICATE_SERIAL", "SUSPICIOUS_VID_PID", "NO_USB_ENTRY", "TIMESTAMP_ANOMALY"})
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "hive")
        name = b"ROOT"                          # a hive with nothing but its root key
        key  = b"nk" + struct.pack("<HQ15IHH", 0x20, 133_500_000_000_000_000, 0, 0, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, 0, 0, 0, len(name), 0) + name
        cell = struct.pack("<i", -(-(-(4 + len(key)) // 8) * 8)) + key
        with open(path, "wb") as fh:
            fh.write(b"regf" + struct.pack("<II", 1, 1) + bytes(24) + struct.pack("<I", 32) + bytes(4096 - 40) + b"hbin" + bytes(28) + cell.ljust(4064, b"\0"))
        root = Hive(path).root
        check("a registry hive is read", root is not None and root.name == "ROOT" and root.wrote is not None and root.wrote.year == datetime(2024, 1, 1).year)
        with open(path, "wb") as fh:
            fh.write(b"no hive")
        try:
            Hive(path)
            check("another file is refused", False)
        except HiveError:
            check("another file is refused", True)
    if all(results):
        ok(f"all {len(results)} checks passed")
        return 0
    err(f"{results.count(False)} of {len(results)} checks failed")
    return 1

def _arguments() -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="OUSBTrace", add_help=False)
    p.add_argument("system", nargs="?")
    p.add_argument("--ntuser", action="append", default=[], metavar="FILE")
    p.add_argument("--software", default="", metavar="FILE")
    p.add_argument("--setupapi", default="", metavar="FILE")
    p.add_argument("-o", "--output", metavar="DIR")
    p.add_argument("--json", action="store_true")
    p.add_argument("--html", metavar="FILE")
    p.add_argument("-T", "--self-test", action="store_true")
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("--version", action="version", version=f"OUSBTrace {VERSION}")
    args = p.parse_args()
    if not args.system and (args.ntuser or args.software or args.setupapi or args.output or args.json or args.html):
        p.error("the path of a SYSTEM hive is needed")
    return args

def _run(args: argparse.Namespace) -> int:
    _CFG.system_hive, _CFG.software_hive, _CFG.setupapi_log = args.system, args.software, args.setupapi
    # with --json standard output holds nothing but the result
    with contextlib.redirect_stdout(sys.stderr if args.json else sys.stdout):
        result = trace(_CFG, args.ntuser)
        if result is None:
            return 1
        good = True
        if args.output:
            _CFG.output_dir = args.output
            good = len(save_report(result, _CFG, args.system)) == 4
        if args.html:
            good = write_as("html", args.html, result, args.system) and good
        if not args.json:
            show_result(result)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str).encode("utf-8", "replace").decode("utf-8"))
    return 0 if good else 1

def main_guard() -> None:
    args = _arguments()
    single_interrupt()
    try:
        if args.self_test:
            banner()
            sys.exit(run_self_test())
        if args.help:
            banner()
            show_help()
            return
        if args.system:
            sys.exit(_run(args))
        main_menu()
    except EOFError:
        print(clr("\n\n  [✔]  Terminated  ·  owlsec.org  🦉\n", C.YELLOW))
    except KeyboardInterrupt:
        print(clr("\n\n  [!]  Interrupted — owlsec.org  🦉\n", C.ORANGE), file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:                     # "OUSBTrace SYSTEM | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())

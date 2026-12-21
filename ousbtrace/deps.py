

#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║                                                                              ║
# ║    ██████╗ ██╗   ██╗███████╗██████╗ ████████╗██████╗  █████╗  ██████╗███████╗║
# ║   ██╔═══██╗██║   ██║██╔════╝██╔══██╗╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝║
# ║   ██║   ██║██║   ██║███████╗██████╔╝   ██║   ██████╔╝███████║██║     █████╗  ║
# ║   ██║   ██║██║   ██║╚════██║██╔══██╗   ██║   ██╔══██╗██╔══██║██║     ██╔══╝  ║
# ║   ╚██████╔╝╚██████╔╝███████║██████╔╝   ██║   ██║  ██║██║  ██║╚██████╗███████╗║
# ║    ╚═════╝  ╚═════╝ ╚══════╝╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝║
# ║                                                                              ║
# ║   Tool        :  OUSBTrace — USB Forensic Trace Analyzer                   ║
# ║   Category    :  OForensics / Windows Artifact Analysis                    ║
# ║   Purpose     :  Parse Windows registry hives for complete USB history     ║
# ║                  USBSTOR · MountedDevices · Enum\USB · SetupAPI            ║
# ║                  Anomaly detection · Risk scoring · Timeline               ║
# ║                  Control-set comparison · JSON/CSV/TXT/HTML export         ║
# ║                  Hash verification · Signature matching · Multi-hive       ║
# ║   Developer   :  khaled.s.haddad                                           ║
# ║   Website     :  owlsec.org                                                ║
# ║   Version     :  v1.0                                                      ║
# ║   Year        :  2026                                                      ║
# ║                                                                             ║
# ║   Requires    :  pip install python-registry colorama                      ║
# ║                                                                             ║
# ║   ⚠  AUTHORISED FORENSIC USE ONLY — CHAIN OF CUSTODY PRESERVED            ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import csv
import hashlib
import html as html_mod
import json
import logging
import math
import os
import platform
import re
import shutil
import signal
import sys
import threading
import time
import weakref
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

# ── OPTIONAL: colorama for Windows ANSI support ──────────────────────────────
try:
    import colorama
    colorama.init(autoreset=False)
    _COLORAMA = True
except ImportError:
    _COLORAMA = False
REGISTRY_OK = False
try:
    from Registry import Registry
    from Registry.Registry import RegistryKeyNotFoundException
    REGISTRY_OK = True
except ImportError:
    Registry = None  # type: ignore
    RegistryKeyNotFoundException = Exception  # type: ignore

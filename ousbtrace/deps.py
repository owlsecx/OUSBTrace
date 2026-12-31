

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
# ║   Version     :  2.0.0                                                     ║
# ║   Year        :  2026                                                      ║
# ║                                                                             ║
# ║   Requires    :  Python standard library only                              ║
# ║                                                                             ║
# ║   ⚠  AUTHORISED FORENSIC USE ONLY — CHAIN OF CUSTODY PRESERVED            ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import json
import math
import os
import platform
import re
import shutil
import struct
import sys
import tempfile
import threading
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

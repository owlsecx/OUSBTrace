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

from .entry_point import main_guard

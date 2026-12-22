<h1 align="center">🦉 OUSBTrace</h1>

<p align="center"><b>USB Forensic Trace Analyzer</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OUSBTrace is a Windows USB forensics tool that works entirely on offline registry hives. Load the SYSTEM hive (and optionally SOFTWARE and NTUSER.DAT) from a forensic image and it reconstructs every USB storage device that was connected: USBSTOR entries, VID/PID pairs, serial numbers, drive letters and volume GUIDs, driver-install history and per-user mount points. It builds a chronological timeline, flags anomalies such as cloned or randomised serials and tampered timestamps, and scores the overall risk. Hives are opened read-only and hashed for chain of custody.

---

## ✨ Features

- Offline parsing of SYSTEM\Enum\USBSTOR, SYSTEM\Enum\USB, MountedDevices, DeviceInstaller and NTUSER.DAT MountPoints2
- Full trace, quick USBSTOR triage and chronological USB timeline modes
- Anomaly engine: duplicate or high-entropy serials, placeholder VID/PIDs, timestamp tampering and mass-clone patterns
- ControlSet001 vs ControlSet002 comparison
- Risk scoring from INFO to CRITICAL
- SHA-256 / SHA-1 hive hashes and UTC timestamps in every report for chain of custody
- Export to JSON, CSV, TXT and an interactive HTML report

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+** with `python-registry` (Windows Registry hive parsing)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OUSBTrace.git
cd OUSBTrace
pip install .          # installs the `OUSBTrace` command
# or run it without installing:
python3 -m ousbtrace
```

## 🚀 Usage

```bash
OUSBTrace

# without installing:
python3 -m ousbtrace --help
```

## 🗂️ Project layout

A Python package (`ousbtrace/`): `config`, `control_sets`, `deps`, `display`, `engine`, `entry_point`, `export`, `help`, `html_report`, `interactive`, `logging`, `menu`, `output_dir`, `parser`, `print_helpers`, `registry_handler`, `safe_iterator`, `ui`, `utils`, `vid_database`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OUSBTrace/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

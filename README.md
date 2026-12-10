# 🦉 OUSBTrace

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OForensics-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OUSBTrace** — USB Forensic Trace Analyzer

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview


OUSBTrace is a USB device forensics and monitoring tool that enumerates connected USB devices and tracks connection and disconnection events over time. It reads device identifiers, vendor/product data and timestamps to build an audit trail. It runs as a desktop application for authorized endpoint-forensics work.

---

## ✨ Features


- Enumeration of connected USB devices with vendor/product identifiers
- Real-time tracking of connect and disconnect events
- Timestamped audit trail of device history
- Device metadata inspection (serial, class, mount points where available)
- Export of the device log for forensic reporting
- Desktop UI in the OWLSec theme with an offline --self-test

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage


```bash
./OUSBTrace
./OUSBTrace --self-test
./OUSBTrace --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OUSBTrace --help   # watch every network call
firejail --net=none ./OUSBTrace --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

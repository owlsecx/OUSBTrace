

from __future__ import annotations
from .deps import Dict

# ══════════════════════════════════════════════════════════════════════════════
#  VID DATABASE
# ══════════════════════════════════════════════════════════════════════════════

VID_DB: Dict[str, str] = {
    "0951": "Kingston Technology",
    "0781": "SanDisk Corporation",
    "058F": "Alcor Micro",
    "048D": "Integrated Technology Express",
    "1058": "Western Digital",
    "13FE": "Phison Electronics",
    "125F": "ADATA Technology",
    "090C": "Silicon Motion",
    "0424": "Microchip Technology",
    "174C": "ASMedia Technology",
    "8087": "Intel Corporation",
    "0BC2": "Seagate Technology",
    "0BDA": "Realtek Semiconductor",
    "152D": "JMicron Technology",
    "05E3": "Genesys Logic",
    "8564": "Transcend Information",
    "1307": "USBest Technology",
    "1986": "Hewlett-Packard",
    "0480": "Toshiba America",
    "0411": "Buffalo Inc.",
    "04E8": "Samsung Electronics",
    "05AC": "Apple Inc.",
    "046D": "Logitech Inc.",
    "0A5C": "Broadcom Corporation",
    "413C": "Dell Computer",
    "17EF": "Lenovo",
    "04F2": "Chicony Electronics",
    "0C45": "Microdia",
    "1D6B": "Linux Foundation",
    "2109": "VIA Labs",
    "067B": "Prolific Technology",
    "9710": "MosChip Semiconductor",
    "0557": "ATEN International",
    "08EC": "A-Max Technology",
    "0584": "RATOC Systems",
    "0789": "Logitec Corporation",
    "0BDB": "Ericsson Business Mobile",
    "04CC": "ST-Ericsson",
    "12D1": "Huawei Technologies",
    "2717": "Xiaomi Inc.",
    "18D1": "Google Inc.",
    "04B3": "IBM Corporation",
    "0E8D": "MediaTek Inc.",
    "05C6": "Qualcomm Inc.",
    "1BCF": "Sunplus Innovation Technology",
    "04DA": "Panasonic Corporation",
    "0409": "NEC Corporation",
    "07B4": "Olympus Corporation",
    "04A9": "Canon Inc.",
    "04B0": "Nikon Corporation",
    "054C": "Sony Corporation",
    "03F0": "HP Inc.",
    "0403": "Future Technology Devices Int.",
    "1A40": "Terminus Technology",
    "1234": "UNKNOWN — Placeholder ID",
    "FFFF": "UNKNOWN — Placeholder ID",
    "0000": "UNKNOWN — Placeholder/Generic",
}

KNOWN_BAD_VID = {"0000", "FFFF", "1234"}
KNOWN_BAD_PID = {"0000", "FFFF", "1234"}


def get_manufacturer(vid: str) -> str:
    if not vid:
        return "Unknown"
    return VID_DB.get(vid.upper(), "Unknown Vendor")

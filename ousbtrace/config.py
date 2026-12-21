

from __future__ import annotations
from .deps import Dict, Optional

# ══════════════════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════

class OUSBTraceConfig:
    def __init__(self):
        self.system_hive:   str  = ""
        self.software_hive: str  = ""
        self.ntuser_hive:   str  = ""
        self.setupapi_log:  str  = ""
        self.output_dir:    str  = "ousbtr_results"
        self.max_devices:   int  = 5000
        self.save_json:     bool = True
        self.save_csv:      bool = True
        self.save_txt:      bool = True
        self.save_html:     bool = True
        self.auto_open:     bool = False


_CFG         = OUSBTraceConfig()
_LAST_RESULT: Optional[Dict] = None

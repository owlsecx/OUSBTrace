from __future__ import annotations
from .deps import Any, Dict, Optional
#  CONFIGURATION

VERSION = "2.0.0"

class OUSBTraceConfig:
    def __init__(self):
        self.system_hive:   str  = ""
        self.software_hive: str  = ""
        self.ntuser_hive:   str  = ""
        self.setupapi_log:  str  = ""
        self.output_dir:    str  = "ousbtr_results"
        self.save_json:     bool = True
        self.save_csv:      bool = True
        self.save_txt:      bool = True
        self.save_html:     bool = True
        self.auto_open:     bool = False

_CFG = OUSBTraceConfig()

# the result of this session, seen by every module
LAST: Dict[str, Optional[Dict[str, Any]]] = {"result": None}

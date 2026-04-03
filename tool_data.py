from dataclasses import dataclass, field
from typing import Optional, Dict


# Import các dataclass đã định nghĩa
from tool_data_output import ToolDataOutputScan, ToolDataOutputAttack, FormDetail, Finding


@dataclass
class ToolData:
    domain: Optional[str] = None                         # Domain chính
    scan: ToolDataOutputScan = field(default_factory=ToolDataOutputScan)     # Output phase scan
    attack: ToolDataOutputAttack = field(default_factory=ToolDataOutputAttack) # Output phase attack
    meta: Dict = field(default_factory=dict)             # Thông tin bổ sung (user, time, config...)


# ========== TỰ TEST MODULE ==========


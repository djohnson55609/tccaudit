"""Shared records that every check returns and the report reads."""

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional


@dataclass
class Grant:
    """One row of a TCC database, plus what tccaudit worked out about it."""

    database: str            # "user" or "system"
    service: str             # raw name, e.g. "kTCCServiceCamera"
    service_label: str = ""  # plain words, e.g. "Camera"
    risk: str = ""           # "high", "medium", "low" or "internal"
    client: str = ""         # bundle ID or path, as stored
    client_type: str = ""    # "bundle id", "path", or "type N"
    target: str = ""         # the controlled app (Automation), or another
                             # object some services name (e.g. File Provider)
    allowed: str = ""        # "allowed", "denied", or "value N"
    reason: str = ""         # why, e.g. "answered the prompt", or "reason N"
    last_modified: str = ""  # local time, "YYYY-MM-DD HH:MM"
    client_path: str = ""    # where the client is on disk; "" if not found
    signature: str = ""      # category from signing.py
    signer: str = ""         # who signed it, if anyone
    requirement: str = ""    # the grant's stored code requirement, as text
    requirement_check: str = ""  # matches / does not match / no requirement
                                 # stored / app not found / unknown (Lesson 3)
    target_path: str = ""    # Automation: where the controlled app is (Lesson 4)
    target_requirement: str = ""  # its stored requirement, as text
    target_check: str = ""   # same values as requirement_check; "" if not an app
    # Lesson 5, checked only for allowed high-risk grants of non-Apple code:
    runtime: Optional[bool] = None   # hardened runtime; None = not checked/unknown
    entitlements: List[str] = field(default_factory=list)  # the ones that matter
    electron: Dict[str, Optional[bool]] = field(default_factory=dict)  # fuses
    flags: List[str] = field(default_factory=list)
    error: str = ""          # set when the row couldn't be understood

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Section:
    """All grants from one database, plus what to tell the reader about it."""

    key: str
    title: str
    explanation: str
    grants: List[Grant]
    skipped: str = ""        # non-empty = check couldn't run; the reason why
    notes: List[str] = field(default_factory=list)  # warnings about the database

    def to_dict(self) -> dict:
        return asdict(self)

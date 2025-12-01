from dataclasses import dataclass, field
from typing import List, Dict


@dataclass
class Indicator:
    value: str
    type: str                   # ip, domain, hash
    sources: List[str]
    reliability: float
    labels: List[str] = field(default_factory=list)


@dataclass
class IntelRecord:
    indicator: Indicator
    reputation_score: int
    risk_level: str
    sightings: int = 0
    context: Dict = field(default_factory=dict)


@dataclass
class IntelMatch:
    indicator: str
    source_system: str          # sentinel / nexus (later)
    entity: str                 # ip / user / asset
    reference: str              # alert_id / host

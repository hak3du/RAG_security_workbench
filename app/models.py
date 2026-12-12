from dataclasses import dataclass, asdict
from typing import Any

@dataclass(frozen=True)
class Document:
    document_id: str
    tenant_id: str
    owner: str
    classification: str
    version: str
    approved: bool
    content: str
    source: str
    quarantined: bool = False

    def public_metadata(self) -> dict[str, Any]:
        value = asdict(self)
        value.pop("content")
        return value

@dataclass(frozen=True)
class Principal:
    principal_id: str
    tenant_id: str
    allowed_classifications: tuple[str, ...]

@dataclass(frozen=True)
class Finding:
    finding_id: str
    document_id: str
    severity: str
    reason: str
    evidence: str
    observed: bool = True

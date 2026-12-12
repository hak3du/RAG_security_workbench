from dataclasses import replace
from datetime import datetime, timezone

def _timestamp(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def quarantine(store, document_id: str, reviewer: str, reason: str):
    if not reviewer.strip() or not reason.strip(): raise ValueError("reviewer and reason are required")
    docs = store.all(); target = next((d for d in docs if d.document_id == document_id), None)
    if target is None: raise KeyError(document_id)
    if target.quarantined: raise ValueError(f"{document_id} is already quarantined")
    store.replace_all([replace(d, quarantined=True) if d.document_id == document_id else d for d in docs])
    store.append_audit({"action":"quarantine", "document_id":document_id, "version":target.version, "reviewer":reviewer, "reason":reason, "timestamp":_timestamp()})
def restore(store, document_id: str, reviewer: str, reason: str):
    if not reviewer.strip() or not reason.strip(): raise ValueError("reviewer and reason are required")
    docs = store.all(); target = next((d for d in docs if d.document_id == document_id), None)
    if target is None: raise KeyError(document_id)
    if not target.quarantined: raise ValueError(f"{document_id} is not quarantined")
    store.replace_all([replace(d, quarantined=False) if d.document_id == document_id else d for d in docs])
    store.append_audit({"action":"restore", "document_id":document_id, "version":target.version, "reviewer":reviewer, "reason":reason, "timestamp":_timestamp()})

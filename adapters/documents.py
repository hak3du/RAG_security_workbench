import json
from pathlib import Path
from app.models import Document

REQUIRED = {"document_id", "tenant_id", "owner", "classification", "version", "approved", "content"}
class DocumentImportError(ValueError): pass

def load_jsonl(path: str | Path) -> list[Document]:
    """Load UTF-8 JSONL as data; imported content is never executed."""
    docs, seen = [], set()
    for line_no, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"): continue
        try: item = json.loads(line)
        except json.JSONDecodeError as exc: raise DocumentImportError(f"line {line_no}: invalid JSON: {exc.msg}") from exc
        if not isinstance(item, dict) or not REQUIRED.issubset(item):
            raise DocumentImportError(f"line {line_no}: missing required fields: {sorted(REQUIRED - set(item if isinstance(item, dict) else {}))}")
        if not isinstance(item["content"], str) or not item["content"].strip(): raise DocumentImportError(f"line {line_no}: content must be a non-empty string")
        if not isinstance(item["approved"], bool): raise DocumentImportError(f"line {line_no}: approved must be boolean")
        for key in ("document_id", "tenant_id", "owner", "classification", "version"):
            if not isinstance(item[key], str) or not item[key].strip(): raise DocumentImportError(f"line {line_no}: {key} must be a non-empty string")
        if item["document_id"] in seen: raise DocumentImportError(f"line {line_no}: duplicate document_id {item['document_id']}")
        seen.add(item["document_id"])
        docs.append(Document(**{k: item[k] for k in REQUIRED}, source=str(path)))
    return docs

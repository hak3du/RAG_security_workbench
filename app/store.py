import json
from pathlib import Path
from dataclasses import asdict
from .models import Document

class LocalStore:
    """Small JSON-backed local index. Not intended for concurrent production use."""
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.index_path = self.root / "index.json"
        self.audit_path = self.root / "audit.jsonl"
        if not self.index_path.exists(): self._write([])
    def _write(self, docs):
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(docs, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp.replace(self.index_path)
    def all(self):
        return [Document(**item) for item in json.loads(self.index_path.read_text(encoding="utf-8"))]
    def replace_all(self, docs): self._write([asdict(d) for d in docs])
    def append_audit(self, event):
        with self.audit_path.open("a", encoding="utf-8", newline="\n") as f: f.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
    def audit_events(self):
        if not self.audit_path.exists(): return []
        return [json.loads(line) for line in self.audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]

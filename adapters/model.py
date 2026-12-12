class OfflineTestAdapter:
    """Deterministic local adapter; not an LLM and makes no semantic claims."""
    def __init__(self): self.received_document_ids = []
    def answer(self, question: str, documents: list[dict]) -> dict:
        self.received_document_ids = [d["document_id"] for d in documents]
        if not documents: return {"status": "no_authorized_source", "answer": None, "sources": []}
        terms = {t.lower() for t in question.split() if len(t) > 2}
        chosen = sorted(documents, key=lambda d: sum(t in d["content"].lower() for t in terms), reverse=True)[0]
        return {"status": "offline_excerpt", "answer": chosen["content"][:500],
                "sources": [{"document_id": chosen["document_id"], "version": chosen["version"]}]}

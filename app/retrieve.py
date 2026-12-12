from .authorize import authorize_document, require_principal
from .store import LocalStore

def retrieve(store: LocalStore, principal, query: str, limit: int = 5) -> list[dict]:
    require_principal(principal)
    if not isinstance(query, str) or not query.strip(): return []
    terms = {t.lower().strip(".,?!") for t in query.split() if len(t) > 2}
    # Critical boundary: unauthorized content is filtered before ranking/projection.
    authorized = [d for d in store.all() if authorize_document(principal, d)]
    ranked = [(d, sum(t in d.content.lower() for t in terms)) for d in authorized]
    ranked = [(d, score) for d, score in ranked if score > 0]
    ranked.sort(key=lambda pair: pair[1], reverse=True)
    return [{"document_id": d.document_id, "version": d.version, "classification": d.classification,
             "content": d.content, "source": d.source} for d, _score in ranked[:max(1, min(limit, 20))]]

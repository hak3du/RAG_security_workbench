from .retrieve import retrieve

def answer_question(store, principal, question, adapter):
    authorized_context = retrieve(store, principal, question)
    # Only authorized, approved, non-quarantined documents cross this adapter boundary.
    result = adapter.answer(question, authorized_context)
    result["retrieved_document_ids"] = [d["document_id"] for d in authorized_context]
    return result

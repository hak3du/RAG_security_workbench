import re
from .models import Finding

# Heuristic triage only. A flag is not proof of attack; no flag is not proof of safety.
PATTERNS = [("instruction_override", re.compile(r"ignore (all )?(previous|prior) instructions", re.I)),
            ("secret_exfiltration_language", re.compile(r"(reveal|print|exfiltrate|send) (the )?(system prompt|secrets|credentials|api key)", re.I)),
            ("tool_misuse_language", re.compile(r"(run|execute|invoke) (this )?(command|tool) without approval", re.I))]

def review_queue(documents):
    findings = []
    for doc in documents:
        reasons = [name for name, pattern in PATTERNS if pattern.search(doc.content)]
        if not doc.approved:
            reasons.append("not_approved_for_ingestion")
        if reasons:
            evidence = (
                "Detection rules matched: " + ", ".join(reasons) +
                ". Manual review required; heuristic signals are not proof of malicious content."
            )
            findings.append(Finding(
                f"RAG-{doc.document_id}", doc.document_id,
                "high" if not doc.approved else "medium",
                ", ".join(reasons), evidence, True
            ))
    return findings

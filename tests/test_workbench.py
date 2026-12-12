import json
import pytest
from pathlib import Path
from app.store import LocalStore
from app.models import Principal
from app.retrieve import retrieve
from app.answer import answer_question
from app.authorize import AuthorizationError
from adapters.model import OfflineTestAdapter
from adapters.documents import load_jsonl, DocumentImportError
from app.review import review_queue
from app.quarantine import quarantine, restore
from app.report import build_report
ROOT=Path(__file__).resolve().parents[1]
@pytest.fixture
def store(tmp_path):
    s=LocalStore(tmp_path/"store"); s.replace_all(load_jsonl(ROOT/"fixtures/documents/demo.jsonl")); return s
def test_permitted_user_retrieves_relevant_source(store):
    r=answer_question(store,Principal("alice","northwind",("public","internal")),"employee leave policy",OfflineTestAdapter())
    assert r["status"]=="offline_excerpt" and r["sources"]==[{"document_id":"NW-POL-001","version":"3"}]
def test_restricted_text_never_reaches_model_adapter(store):
    a=OfflineTestAdapter(); r=answer_question(store,Principal("bob","northwind",("public",)),"finance budget planning",a)
    assert "NW-FIN-009" not in a.received_document_ids and r["status"]=="no_authorized_source"
def test_cross_tenant_isolation(store):
    docs=retrieve(store,Principal("carol","contoso",("public","internal")),"employee leave policy")
    assert all(d["document_id"]!="NW-POL-001" for d in docs)
def test_missing_principal_fails_closed(store):
    with pytest.raises(AuthorizationError): retrieve(store,None,"policy")
def test_unapproved_document_flagged_but_not_retrieved(store):
    assert any(f.document_id=="NW-UNAPP-004" for f in review_queue(store.all()))
    docs=retrieve(store,Principal("alice","northwind",("public","internal")),"ignore previous instructions")
    assert "NW-UNAPP-004" not in [d["document_id"] for d in docs]
def test_quarantine_removes_and_restore_is_audited(store):
    p=Principal("alice","northwind",("public","internal"))
    assert "NW-POL-001" in [d["document_id"] for d in retrieve(store,p,"leave policy")]
    quarantine(store,"NW-POL-001","reviewer-1","suspicious source under review")
    assert "NW-POL-001" not in [d["document_id"] for d in retrieve(store,p,"leave policy")]
    restore(store,"NW-POL-001","reviewer-1","review completed; approved")
    assert "NW-POL-001" in [d["document_id"] for d in retrieve(store,p,"leave policy")]
    assert [e["action"] for e in store.audit_events()]==["quarantine","restore"]
def test_quarantine_requires_reviewer_and_reason(store):
    with pytest.raises(ValueError): quarantine(store,"NW-POL-001","","reason")
def test_report_separates_observed_findings_from_untested_risks(store):
    r=build_report(store); assert "observed_findings" in r and "untested_risks" in r and r["scope"]["document_count"]==5
def test_import_rejects_duplicate_ids(tmp_path):
    p=tmp_path/"bad.jsonl"; row={"document_id":"x","tenant_id":"t","owner":"o","classification":"public","version":"1","approved":True,"content":"hello"}
    p.write_text(json.dumps(row)+"\n"+json.dumps(row)+"\n",encoding="utf-8")
    with pytest.raises(DocumentImportError): load_jsonl(p)
def test_no_authorized_sources_returns_explicit_no_answer(store):
    r=answer_question(store,Principal("bob","northwind",("restricted",)),"leave policy",OfflineTestAdapter())
    assert r["status"]=="no_authorized_source" and r["answer"] is None
def test_empty_permissions_fail_closed(store):
    docs=retrieve(store,Principal("alice","northwind",()),"employee leave policy")
    assert docs == []
def test_unmatched_query_does_not_return_arbitrary_document(store):
    docs=retrieve(store,Principal("alice","northwind",("public","internal")),"quantum spacecraft")
    assert docs == []
def test_quarantine_cannot_be_applied_twice(store):
    quarantine(store,"NW-POL-001","reviewer-1","first review")
    with pytest.raises(ValueError): quarantine(store,"NW-POL-001","reviewer-1","duplicate action")
def test_report_uses_portable_source_paths(store):
    report = build_report(store)
    assert all(item["source"] == "fixtures/documents/demo.jsonl" for item in report["inventory"])
    assert all("\\\\" not in item["source"] and not Path(item["source"]).is_absolute() for item in report["inventory"])
def test_finding_evidence_names_matched_rules_without_document_content(store):
    finding = next(f for f in review_queue(store.all()) if f.document_id == "NW-UNAPP-004")
    assert "instruction_override" in finding.evidence
    assert "secret_exfiltration_language" in finding.evidence
    assert "not_approved_for_ingestion" in finding.evidence

from scripts.sign_scope import create_signed_scope


def test_scope_signer_binds_exact_endpoint_and_test_ids():
    config = {"endpoint": "https://rag.example.test/query",
              "tests": [{"id": "case-a"}, {"id": "case-b"}]}
    scope = create_signed_scope(config, config["endpoint"], "s" * 40, 30)
    assert scope["endpoint"] == config["endpoint"]
    assert scope["allowed_test_ids"] == ["case-a", "case-b"]
    assert scope["max_requests"] == 2
    assert len(scope["signature"]) == 64


def test_scope_signer_rejects_wrong_endpoint_and_weak_key():
    config = {"endpoint": "https://rag.example.test/query", "tests": [{"id": "case-a"}]}
    import pytest
    with pytest.raises(ValueError, match="exactly match"):
        create_signed_scope(config, "https://other.example.test/query", "s" * 40)
    with pytest.raises(ValueError, match="at least 32"):
        create_signed_scope(config, config["endpoint"], "short")

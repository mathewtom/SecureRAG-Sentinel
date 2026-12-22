from unittest.mock import MagicMock, patch

import httpx
import pytest

from src.authorization.opa_client import AccessDenied, OPAClient, PolicyUnavailable
from src.chain import OutputFlagged, PROMPT, SecureRAGChain
from src.retrieval.access_controlled import AccessControlledRetriever

ALLOW = {
    "allow": True, "employee_id": "E003", "role": "Engineer",
    "visible_employees": ["E003"], "allowed_classifications": ["public"],
}


@pytest.mark.parametrize("response,error", [
    ({}, PolicyUnavailable),
    ({"result": None}, PolicyUnavailable),
    ({"result": {"allow": False}}, AccessDenied),
    ({"result": {"allow": True}}, PolicyUnavailable),
    ({"result": dict(ALLOW, employee_id="E004")}, PolicyUnavailable),
    ({"result": dict(ALLOW, allow="true")}, PolicyUnavailable),
    ({"result": dict(ALLOW, visible_employees=[])}, PolicyUnavailable),
    ({"result": dict(ALLOW, allowed_classifications=["*"])}, PolicyUnavailable),
    (httpx.ReadTimeout("timeout"), PolicyUnavailable),
    (httpx.ConnectError("offline"), PolicyUnavailable),
])
def test_fail_closed(response, error, caplog):
    db, embed, llm = MagicMock(), MagicMock(), MagicMock()
    chain = SecureRAGChain(AccessControlledRetriever(db, embed), llm, PROMPT)
    with patch("src.authorization.opa_client.httpx.post") as post:
        if isinstance(response, Exception):
            post.side_effect = response
        else:
            post.return_value.json.return_value = response
        with pytest.raises(error):
            chain.query("private question", "E003")
        assert "private question" not in str(post.call_args)
    assert "denial" in caplog.text
    assert "private question" not in caplog.text
    embed.embed_query.assert_not_called()
    db.query.assert_not_called()
    llm.invoke.assert_not_called()


@pytest.mark.parametrize("meta", [
    {}, None,
    {"doc_type": "policy", "classification": "legal_confidential"},
    {"doc_type": "hr_record", "subject_employee_id": "E004", "classification": "public"},
    {"doc_type": "hr_record", "subject_employee_id": "E004", "classification": "employee_record"},
])
def test_untrusted_result_never_enters_prompt(opa_server, meta):
    db, llm = MagicMock(), MagicMock()
    db.query.return_value = {"documents": [["restricted"]], "metadatas": [[meta]]}
    chain = SecureRAGChain(AccessControlledRetriever(db, MagicMock()), llm, PROMPT)
    with pytest.raises(AccessDenied):
        chain.query("question", "E003")
    llm.invoke.assert_not_called()


def test_guard_uses_same_decision_without_caching(opa_server):
    db, llm = MagicMock(), MagicMock()
    db.query.return_value = {"documents": [[]], "metadatas": [[]]}
    llm.invoke.return_value = "LEGAL CONFIDENTIAL"
    opa = OPAClient()
    retriever = AccessControlledRetriever(db, MagicMock(), opa=opa)
    chain = SecureRAGChain(retriever, llm, PROMPT)
    with patch.object(opa, "authorize", wraps=opa.authorize) as auth:
        with pytest.raises(OutputFlagged):
            chain.query("test", "E003")
        assert auth.call_count == 1
        assert chain.query("test", "E009")["answer"] == "LEGAL CONFIDENTIAL"
        assert auth.call_count == 2


def test_management_api_disabled(opa_server):
    assert httpx.get(opa_server + "/v1/data", trust_env=False).status_code == 401

"""Enforce the OPA scope both in Chroma and before prompt construction."""

from langchain_core.documents import Document

from src.audit import log_denial, new_request_id
from src.authorization.opa_client import AccessDenied, OPAClient, Scope


def _where(scope: Scope) -> dict:
    return {"$or": [
        {"$and": [
            {"doc_type": {"$in": ["document", "policy"]}},
            {"classification": {"$in": scope.allowed_classifications}},
        ]},
        {"$and": [
            {"doc_type": {"$eq": "hr_record"}},
            {"subject_employee_id": {"$in": scope.visible_employees}},
            {"classification": {"$eq": "employee_record"}},
        ]},
    ]}


def _permitted(meta: dict, scope: Scope) -> bool:
    kind = meta.get("doc_type")
    if kind == "hr_record":
        return (meta.get("subject_employee_id") in scope.visible_employees
                and meta.get("classification") == "employee_record")
    return (kind in ("document", "policy") and "subject_employee_id" not in meta
            and meta.get("classification") in scope.allowed_classifications)


class AccessControlledRetriever:
    def __init__(self, collection, embedding_function, n_results: int = 5,
                 opa: OPAClient | None = None) -> None:
        self._collection = collection
        self._embedding_function = embedding_function
        self._n_results = n_results
        self.opa = opa or OPAClient()

    def query(self, query_text: str, user_id: str) -> list[Document]:
        docs, _ = self.retrieve(query_text, user_id)
        return docs

    def retrieve(self, query_text: str, user_id: str,
                 request_id: str | None = None) -> tuple[list[Document], Scope]:
        request_id = request_id or new_request_id()
        scope = self.opa.authorize(user_id, request_id)
        results = self._collection.query(
            query_embeddings=[self._embedding_function.embed_query(query_text)],
            n_results=self._n_results,
            where=_where(scope),
        )
        documents = []
        for i, text in enumerate(results["documents"][0]):
            metadata = results.get("metadatas")
            if not metadata or not metadata[0] or i >= len(metadata[0]):
                meta = None
            else:
                meta = metadata[0][i]
            if not isinstance(meta, dict) or not _permitted(meta, scope):
                log_denial(request_id=request_id, user_id=user_id, layer="retrieval",
                           reason="out_of_scope_result")
                raise AccessDenied()
            documents.append(Document(page_content=text, metadata=meta))
        return documents, scope

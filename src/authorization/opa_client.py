"""One fail-closed OPA decision per retrieval. Never send query or record text."""

import json
import logging
import os
from typing import Annotated

import httpx
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from src.audit import log_denial, new_request_id

logger = logging.getLogger("securerag.audit")
Employee = Annotated[str, StringConstraints(pattern=r"^E[0-9]+$")]
Label = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*$")]


class AccessDenied(Exception):
    """Explicit policy denial."""


class PolicyUnavailable(Exception):
    """No trustworthy decision could be obtained."""


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    allow: bool
    employee_id: Employee
    role: str = Field(min_length=1, max_length=200)
    visible_employees: list[Employee] = Field(min_length=1)
    allowed_classifications: list[Label] = Field(min_length=1)


class OPAClient:
    def __init__(self, url: str | None = None):
        base = url or os.getenv("OPA_URL", "http://127.0.0.1:8181")
        self.endpoint = base.rstrip("/") + "/v1/data/sentinel/decision"

    def authorize(self, user_id: str, request_id: str | None = None) -> Scope:
        request_id = request_id or new_request_id()
        event = dict(request_id=request_id, user_id=user_id, layer="opa")
        payload = {
            "subject": {"employee_id": user_id},
            "action": "documents.retrieve",
            "resource": {"type": "knowledge_base"},
        }
        try:
            response = httpx.post(
                self.endpoint, json={"input": payload}, timeout=2.0,
                trust_env=False, follow_redirects=False,
            )
            response.raise_for_status()
            result = response.json()["result"]
            if result.get("allow") is False:
                log_denial(**event, reason="policy_denied")
                raise AccessDenied()
            scope = Scope.model_validate(result)
            if not scope.allow or scope.employee_id != user_id:
                raise ValueError("Invalid scope")
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, TypeError, KeyError, AttributeError) as exc:
            log_denial(**event, reason="policy_unavailable")
            raise PolicyUnavailable() from exc

        logger.info(json.dumps({"event": "authorization", **event, "action": payload["action"],
                                "decision": "allow"}))
        return scope

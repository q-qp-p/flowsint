"""POST /api/enrichers/templates/generate when no LLM key is configured."""

import uuid

from flowsint_core.core.auth import create_access_token
from flowsint_core.core.models import Profile


def test_generate_without_llm_api_key_returns_422(client, db_session, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "mistral")
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    user = Profile(id=uuid.uuid4(), email="user@example.com", hashed_password="x")
    db_session.add(user)
    db_session.commit()

    res = client.post(
        "/api/enrichers/templates/generate",
        json={"prompt": "Look up a username on GitHub"},
        headers={"Authorization": f"Bearer {create_access_token({'sub': user.email})}"},
    )

    assert res.status_code == 422
    assert "MISTRAL_API_KEY in the Vault" in res.json()["detail"]

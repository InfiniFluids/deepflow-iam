"""Verify canonical HTTP Error Envelope, X-Request-Id tracing, and ComputeError schema."""

import httpx
import pytest
from deepflow_iam_sdk import ComputeError

from iam.api.app import create_iam_app


@pytest.mark.asyncio
async def test_error_envelope_and_request_id_echo() -> None:
    app = create_iam_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # Unauthenticated /api/v1/auth/session echoes X-Request-Id and canonical code
        resp = await client.get(
            "/api/v1/auth/session",
            headers={"X-Request-Id": "req_trace_test_01"},
        )
        assert resp.status_code == 401
        assert resp.headers.get("X-Request-Id") == "req_trace_test_01"
        body = resp.json()
        assert body["code"] == "AUTH_REQUIRED"
        assert body["service"] == "deepflow-iam"
        assert body["request_id"] == "req_trace_test_01"
        assert "detail" in body

        # Missing X-Request-Id auto-generates req_* and preserves backward-compatible detail on 422
        bad = await client.post("/api/v1/auth/cookie-login", json={})
        assert bad.status_code == 422
        rid = bad.headers.get("X-Request-Id", "")
        assert rid.startswith("req_")
        bad_body = bad.json()
        assert bad_body["code"] == "VALIDATION_ERROR"
        assert bad_body["service"] == "deepflow-iam"
        assert bad_body["request_id"] == rid
        assert isinstance(bad_body["detail"], list)


def test_compute_error_contract() -> None:
    err = ComputeError(
        code="SFINCS_SOLVER_DIVERGED",
        stage="solve",
        retryable=False,
        service="deepflow-flood",
        detail="SFINCS exited with code 1",
        request_id="req_abc123",
        params={"exit_code": 1},
    )
    assert err.code == "SFINCS_SOLVER_DIVERGED"
    assert err.retryable is False

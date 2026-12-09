import json

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routers.tool_pages import TOOLS
from app.schemas.oci_iam_policy import GeminiPolicyAnalysis

client = TestClient(app)


@pytest.mark.parametrize(
    ("name", "endpoint", "media_type"),
    [
        ("aws-iam", "/api/aws/iam-validate", "text/plain"),
        ("aws-terraform", "/api/aws/terraform-plan-analyze", "application/json"),
        ("oci-terraform", "/api/oci/terraform-plan-analyze", "application/json"),
        ("oci-iam", "/api/oci/iam-policy-analyze", "application/json"),
    ],
)
def test_analysis_pages_link_to_existing_api(
    name: str, endpoint: str, media_type: str
) -> None:
    response = client.get(f"/tools/{name}")

    assert response.status_code == 200
    assert f'data-endpoint="{endpoint}"' in response.text
    assert f'data-content-type="{media_type}"' in response.text
    assert f'href="/api-examples#{name}"' in response.text
    assert "/static/js/analyze_tool.js" in response.text


def test_examples_page_covers_all_json_requests() -> None:
    response = client.get("/api-examples")

    assert response.status_code == 200
    for filename in (
        "policy.json",
        "aws-plan.json",
        "oci-plan.json",
        "oci-policy.json",
    ):
        assert f"--data-binary @{filename}" in response.text
    assert "Content-Type: text/plain" in response.text
    assert "Content-Type: application/json" in response.text
    assert 'href="/tools/oci-iam"' in response.text


def test_unknown_tool_is_not_served() -> None:
    assert client.get("/tools/unknown").status_code == 404


@pytest.mark.parametrize("name", list(TOOLS))
def test_documented_payload_is_accepted(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakeAnalyzer:
        async def analyze(
            self, statements: list[tuple[int, str]]
        ) -> GeminiPolicyAnalysis:
            assert statements
            return GeminiPolicyAnalysis(findings=[])

    monkeypatch.setattr(app.state, "oci_iam_policy_analyzer", FakeAnalyzer())
    tool = TOOLS[name]
    response = client.post(
        tool["endpoint"],
        content=json.dumps(tool["payload"]),
        headers={"Content-Type": tool["media_type"]},
    )

    assert response.status_code == 200, response.text
    assert response.json().get("valid", True)

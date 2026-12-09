import json
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=Path(__file__).parent.parent / "templates")
PUBLIC_URL = "https://infralab.fuda.com.br"

POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}
OCI_STATEMENTS = [
    "Allow group Developers to inspect instances in compartment DEV",
    "Allow group Developers to read instances in compartment DEV",
]


def terraform_example(provider: str, namespace: str, resource_type: str) -> dict:
    return {
        "format_version": "1.2",
        "resource_changes": [
            {
                "address": f"{resource_type}.example",
                "mode": "managed",
                "type": resource_type,
                "provider_name": f"registry.terraform.io/{namespace}/{provider}",
                "change": {"actions": ["create"], "before": None, "after": {}},
            },
        ],
    }


TOOLS = {
    "aws-iam": {
        "title": "AWS IAM Policy Validator",
        "help": "Paste an AWS identity policy or open a local JSON file.",
        "endpoint": "/api/aws/iam-validate",
        "media_type": "text/plain",
        "filename": "policy.json",
        "limit": 32 * 1024,
        "payload": POLICY,
    },
    "aws-terraform": {
        "title": "AWS Terraform Plan Inspector",
        "help": "Paste or open a plan exported with terraform show -json.",
        "endpoint": "/api/aws/terraform-plan-analyze",
        "media_type": "application/json",
        "filename": "aws-plan.json",
        "limit": 1024 * 1024,
        "payload": terraform_example("aws", "hashicorp", "aws_s3_bucket"),
    },
    "oci-terraform": {
        "title": "OCI Terraform Plan Inspector",
        "help": "Paste or open a plan exported with terraform show -json.",
        "endpoint": "/api/oci/terraform-plan-analyze",
        "media_type": "application/json",
        "filename": "oci-plan.json",
        "limit": 1024 * 1024,
        "payload": terraform_example("oci", "oracle", "oci_core_vcn"),
    },
    "oci-iam": {
        "title": "OCI IAM Policy Analyzer",
        "help": "Enter one OCI Allow statement per line or paste the request JSON.",
        "endpoint": "/api/oci/iam-policy-analyze",
        "media_type": "application/json",
        "filename": "oci-policy.json",
        "limit": 32 * 1024,
        "payload": {"statements": OCI_STATEMENTS},
    },
}


@router.get("/tools/{tool_name}", response_class=HTMLResponse)
async def show_tool(request: Request, tool_name: str) -> HTMLResponse:
    tool = TOOLS.get(tool_name)
    if tool is None:
        raise HTTPException(status_code=404)
    statements = tool_name == "oci-iam"
    sample = (
        "\n".join(OCI_STATEMENTS)
        if statements
        else json.dumps(tool["payload"], indent=2)
    )
    return templates.TemplateResponse(
        request=request,
        name="analyze_tool.html",
        context={
            "tool": tool,
            "tool_name": tool_name,
            "statements": statements,
            "sample": sample,
        },
    )


@router.get("/api-examples", response_class=HTMLResponse)
async def show_api_examples(request: Request) -> HTMLResponse:
    examples = {
        name: {
            **tool,
            "sample": json.dumps(tool["payload"], indent=2),
            "command": (
                f"curl -sS '{PUBLIC_URL}{tool['endpoint']}' "
                f"-H 'Content-Type: {tool['media_type']}' "
                f"--data-binary @{tool['filename']}"
            ),
        }
        for name, tool in TOOLS.items()
    }
    return templates.TemplateResponse(
        request=request,
        name="api_examples.html",
        context={"examples": examples, "public_url": PUBLIC_URL},
    )

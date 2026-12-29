"""Check, and close, the Cognito setting that lets users edit the claims this gateway trusts."""

from __future__ import annotations

import os

from containment_gate.awsenv import load_aws_env

TRUSTED = {"custom:tenant_id", "custom:authority_eur", "custom:countries"}


def _client():
    import boto3

    load_aws_env()
    ids = {
        "UserPoolId": os.environ["CONTAINMENT_COGNITO_POOL_ID"],
        "ClientId": os.environ["CONTAINMENT_COGNITO_CLIENT_ID"],
    }
    return boto3.client("cognito-idp", region_name=os.environ["AWS_REGION"]), ids


def user_writable() -> list[str]:
    """Trusted claims that a signed-in user can change. An app client with no write list allows all of them."""
    client, ids = _client()
    allowed = client.describe_user_pool_client(**ids)["UserPoolClient"].get("WriteAttributes")
    return sorted(TRUSTED if allowed is None else TRUSTED & set(allowed))


def lock() -> None:
    """Let users change only their email. The update call resets whatever it is not given, so all else is sent back."""
    client, ids = _client()
    current = client.describe_user_pool_client(**ids)["UserPoolClient"]
    # Describe returns a few fields that update does not take, such as the creation date.
    accepted = client.meta.service_model.operation_model("UpdateUserPoolClient").input_shape.members
    keep = {key: value for key, value in current.items() if key in accepted}
    client.update_user_pool_client(**{**keep, "WriteAttributes": ["email"]})

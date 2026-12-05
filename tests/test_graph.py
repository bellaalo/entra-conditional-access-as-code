import json

import pytest

from ca_drift.graph import CLOUDS, GraphClient, GraphError, HttpResult, acquire_token


def _json(status: int, payload: dict) -> HttpResult:
    return HttpResult(status=status, body=json.dumps(payload).encode("utf-8"))


def test_access_token_from_environment_does_not_call_the_network():
    def transport(request, timeout):
        raise AssertionError("token endpoint should not be called")

    token = acquire_token(CLOUDS["public"], {"GRAPH_ACCESS_TOKEN": "already-issued"}, transport)
    assert token == "already-issued"


def test_token_error_does_not_echo_the_client_secret():
    secret = "super-secret-client-value"

    def transport(request, timeout):
        assert secret.encode("utf-8") in request.data
        return _json(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret."})

    with pytest.raises(GraphError) as caught:
        acquire_token(
            CLOUDS["public"],
            {
                "AZURE_TENANT_ID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "AZURE_CLIENT_ID": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "AZURE_CLIENT_SECRET": secret,
            },
            transport,
        )
    message = str(caught.value)
    assert secret not in message
    assert "invalid_client" in message
    assert "HTTP 401" in message


def test_federated_assertion_uses_client_assertion_grant(tmp_path):
    assertion = tmp_path / "assertion.jwt"
    assertion.write_text("header.payload.sig\n", encoding="utf-8")
    seen = {}

    def transport(request, timeout):
        seen["url"] = request.full_url
        seen["body"] = request.data.decode("utf-8")
        return _json(200, {"access_token": "federated-token"})

    token = acquire_token(
        CLOUDS["usgovernment"],
        {
            "AZURE_TENANT_ID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "AZURE_CLIENT_ID": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "AZURE_FEDERATED_TOKEN_FILE": str(assertion),
        },
        transport,
    )
    assert token == "federated-token"
    assert seen["url"].startswith("https://login.microsoftonline.us/")
    assert "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer" in seen["body"]
    assert "client_assertion=header.payload.sig" in seen["body"]
    assert "scope=https%3A%2F%2Fgraph.microsoft.us%2F.default" in seen["body"]
    assert "client_secret" not in seen["body"]


def test_federated_request_targets_the_cloud_login_host(tmp_path):
    assertion = tmp_path / "token"
    assertion.write_text("header.payload.sig\n", encoding="utf-8")
    seen = {}

    def transport(request, timeout):
        seen["url"] = request.full_url
        return _json(200, {"access_token": "federated-token"})

    acquire_token(
        CLOUDS["china"],
        {
            "AZURE_TENANT_ID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "AZURE_CLIENT_ID": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "AZURE_FEDERATED_TOKEN_FILE": str(assertion),
        },
        transport,
    )
    assert seen["url"] == (
        "https://login.chinacloudapi.cn/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/oauth2/v2.0/token"
    )


def test_pagination_follows_next_link_and_rejects_other_hosts():
    pages = {
        "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies": {
            "value": [{"id": "one", "displayName": "CA001"}],
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc",
        },
        "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=abc": {
            "value": [{"id": "two", "displayName": "CA002"}],
        },
    }

    def transport(request, timeout):
        assert request.get_header("Authorization") == "Bearer test-token"
        return _json(200, pages[request.full_url])

    client = GraphClient(CLOUDS["public"], "test-token", transport)
    policies = client.list_policies()
    assert [policy["id"] for policy in policies] == ["one", "two"]


def test_next_link_must_stay_on_the_graph_host():
    def transport(request, timeout):
        return _json(
            200,
            {
                "value": [],
                "@odata.nextLink": "https://evil.example/identity/conditionalAccess/policies",
            },
        )

    client = GraphClient(CLOUDS["public"], "test-token", transport)
    with pytest.raises(GraphError, match="evil.example"):
        client.list_policies()


def test_http_error_reports_graph_code_without_the_bearer_token():
    def transport(request, timeout):
        return _json(403, {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges."}})

    client = GraphClient(CLOUDS["public"], "test-token", transport)
    with pytest.raises(GraphError, match="Authorization_RequestDenied") as caught:
        client.list_named_locations()
    assert "test-token" not in str(caught.value)


def test_repeated_next_link_is_rejected():
    url = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations"

    def transport(request, timeout):
        return _json(200, {"value": [{"id": "x"}], "@odata.nextLink": url})

    client = GraphClient(CLOUDS["public"], "test-token", transport)
    with pytest.raises(GraphError, match="repeated"):
        client.list_named_locations()

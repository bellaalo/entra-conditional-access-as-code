"""Read-only Microsoft Graph client for Conditional Access.

Endpoints, all v1.0:

- GET /identity/conditionalAccess/policies
  https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0
- GET /identity/conditionalAccess/namedLocations
  https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-namedlocations?view=graph-rest-1.0
- GET /groups?$filter=displayName eq '{name}'&$select=id,displayName,securityEnabled
  Used only with --include-groups. Needs Group.Read.All.

Least privilege for export and drift is the application permission Policy.Read.All.
Token acquisition uses the v2.0 client-credentials endpoint. A client secret is read
from the environment and is never placed on the process argv or in error text.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, Mapping

from ca_drift import __version__

POLICIES_PATH = "/identity/conditionalAccess/policies"
NAMED_LOCATIONS_PATH = "/identity/conditionalAccess/namedLocations"
USER_AGENT = f"ca-drift/{__version__}"

Transport = Callable[[urllib.request.Request, float], "HttpResult"]


class GraphError(RuntimeError):
    """A Graph or token request failed."""


@dataclass(frozen=True)
class HttpResult:
    status: int
    body: bytes


@dataclass(frozen=True)
class Cloud:
    name: str
    graph_base: str
    login_base: str
    resource: str

    @property
    def graph_host(self) -> str:
        host = urllib.parse.urlparse(self.graph_base).hostname
        if not host:
            raise GraphError(f"Cloud {self.name} has no Graph host.")
        return host


CLOUDS: dict[str, Cloud] = {
    "public": Cloud(
        name="public",
        graph_base="https://graph.microsoft.com/v1.0",
        login_base="https://login.microsoftonline.com",
        resource="https://graph.microsoft.com",
    ),
    "usgovernment": Cloud(
        name="usgovernment",
        graph_base="https://graph.microsoft.us/v1.0",
        login_base="https://login.microsoftonline.us",
        resource="https://graph.microsoft.us",
    ),
    "usgovernment_dod": Cloud(
        name="usgovernment_dod",
        graph_base="https://dod-graph.microsoft.us/v1.0",
        login_base="https://login.microsoftonline.us",
        resource="https://dod-graph.microsoft.us",
    ),
    "china": Cloud(
        name="china",
        graph_base="https://microsoftgraph.chinacloudapi.cn/v1.0",
        login_base="https://login.chinacloudapi.cn",
        resource="https://microsoftgraph.chinacloudapi.cn",
    ),
}


def urllib_transport(request: urllib.request.Request, timeout: float) -> HttpResult:
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return HttpResult(status=response.status, body=response.read())
    except urllib.error.HTTPError as exc:
        return HttpResult(status=exc.code, body=exc.read())


def _decode_json(result: HttpResult) -> dict:
    if not result.body:
        return {}
    try:
        payload = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GraphError(f"Graph returned HTTP {result.status} with a non-JSON body.") from exc
    if not isinstance(payload, dict):
        raise GraphError(f"Graph returned HTTP {result.status} with a JSON value that is not an object.")
    return payload


def _graph_error(status: int, payload: dict) -> GraphError:
    error = payload.get("error")
    if isinstance(error, dict):
        code = str(error.get("code") or "unknown")
        message = str(error.get("message") or "").strip()
        detail = f"{code}: {message}" if message else code
    else:
        detail = "see the Entra sign-in and service principal permissions"
    return GraphError(f"Graph request failed with HTTP {status} ({detail}).")


def acquire_token(
    cloud: Cloud,
    environ: Mapping[str, str] | None = None,
    transport: Transport = urllib_transport,
    timeout: float = 30,
) -> str:
    """Return a Graph access token from the environment.

    Precedence is an existing bearer token, then a workload-identity assertion
    file, then a client secret. The secret is sent only in the token POST body.
    """

    env = os.environ if environ is None else environ
    existing = env.get("GRAPH_ACCESS_TOKEN", "").strip()
    if existing:
        return existing

    tenant_id = env.get("AZURE_TENANT_ID", "").strip()
    client_id = env.get("AZURE_CLIENT_ID", "").strip()
    if not tenant_id or not client_id:
        raise GraphError(
            "Set GRAPH_ACCESS_TOKEN, or AZURE_TENANT_ID and AZURE_CLIENT_ID "
            "with AZURE_FEDERATED_TOKEN_FILE or AZURE_CLIENT_SECRET."
        )

    form = {
        "client_id": client_id,
        "scope": f"{cloud.resource}/.default",
        "grant_type": "client_credentials",
    }
    assertion_path = env.get("AZURE_FEDERATED_TOKEN_FILE", "").strip()
    client_secret = env.get("AZURE_CLIENT_SECRET", "")
    if assertion_path:
        try:
            with open(assertion_path, encoding="utf-8") as handle:
                assertion = handle.read().strip()
        except OSError as exc:
            raise GraphError(f"Could not read AZURE_FEDERATED_TOKEN_FILE: {exc.strerror or exc.__class__.__name__}.") from exc
        if not assertion:
            raise GraphError("AZURE_FEDERATED_TOKEN_FILE is empty.")
        form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        form["client_assertion"] = assertion
    elif client_secret:
        form["client_secret"] = client_secret
    else:
        raise GraphError("Set AZURE_FEDERATED_TOKEN_FILE or AZURE_CLIENT_SECRET to acquire a Graph token.")

    url = f"{cloud.login_base}/{tenant_id}/oauth2/v2.0/token"
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(form).encode("utf-8"),
        headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    result = transport(request, timeout)
    payload = _decode_json(result)
    if result.status != 200:
        error = str(payload.get("error") or "token_request_failed")
        description = str(payload.get("error_description") or "").split("\r\n", 1)[0].strip()
        if len(description) > 400:
            description = description[:400] + "..."
        suffix = f": {description}" if description else ""
        raise GraphError(f"Token request failed with HTTP {result.status} ({error}{suffix}).")
    token = payload.get("access_token")
    if not isinstance(token, str) or not token:
        raise GraphError("Token response did not contain an access token.")
    return token


class GraphClient:
    def __init__(
        self,
        cloud: Cloud,
        access_token: str,
        transport: Transport = urllib_transport,
        timeout: float = 30,
    ) -> None:
        self.cloud = cloud
        self._access_token = access_token
        self._transport = transport
        self._timeout = timeout

    def list_policies(self) -> list[dict]:
        return self._list(POLICIES_PATH)

    def list_named_locations(self) -> list[dict]:
        return self._list(NAMED_LOCATIONS_PATH)

    def list_groups_by_display_name(self, display_names: list[str]) -> list[dict]:
        found: list[dict] = []
        for name in display_names:
            escaped = name.replace("'", "''")
            query = urllib.parse.urlencode(
                {
                    "$filter": f"displayName eq '{escaped}'",
                    "$select": "id,displayName,securityEnabled",
                },
                safe="$,'",
            )
            found.extend(self._list(f"/groups?{query}"))
        return found

    def _list(self, path_or_url: str) -> list[dict]:
        url = path_or_url if path_or_url.startswith("https://") else f"{self.cloud.graph_base}{path_or_url}"
        items: list[dict] = []
        seen: set[str] = set()
        while url:
            if url in seen:
                raise GraphError("Graph pagination repeated a nextLink. Refusing to loop.")
            seen.add(url)
            self._assert_graph_url(url)
            payload = self._get_object(url)
            value = payload.get("value", [])
            if not isinstance(value, list):
                raise GraphError("Graph list response did not contain a value array.")
            items.extend(item for item in value if isinstance(item, dict))
            next_link = payload.get("@odata.nextLink")
            url = next_link if isinstance(next_link, str) and next_link else ""
        return items

    def _get_object(self, url: str) -> dict:
        request = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {self._access_token}",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
            method="GET",
        )
        result = self._transport(request, self._timeout)
        payload = _decode_json(result)
        if result.status != 200:
            raise _graph_error(result.status, payload)
        return payload

    def _assert_graph_url(self, url: str) -> None:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or parsed.hostname != self.cloud.graph_host:
            raise GraphError(
                f"Refusing Graph URL on host {parsed.hostname!r}. Expected {self.cloud.graph_host}."
            )

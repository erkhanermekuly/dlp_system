"""The API for external systems (ТЗ 2.1): AP-01 the description in OpenAPI made from the routes of the server, its schemas
checked against live answers; IG-03 tokens of external systems with their own rights, in the audit log, revocable."""

from uuid import uuid4

import httpx

import harness
from test_system import client, make_agent, make_policy  # noqa: F401
from test_enterprise import event, future, incident


def incident_in(c, department):
    """An open incident on a computer of a department of its own: the default one is crowded by other scenarios, and
    every computer there multiplies the unconfirmed policies the operational report lists."""
    _, headers, _ = make_agent(c, department)
    p = make_policy(c, condition="any", value=str(uuid4()), department=department)
    assert c.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200
    assert c.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event({"serial": "TOKEN-" + str(uuid4())})]}).status_code == 200
    return next(x for x in c.get("/api/v1/incidents").json() if x["policy_id"] == p["id"])


def valid(value, schema, components, where="$"):
    """A small checker of the JSON Schema the document uses: $ref, type, required, properties, items, enum."""
    if "$ref" in schema:
        return valid(value, components[schema["$ref"].split("/")[-1]], components, where)
    kind = schema.get("type")
    checks = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}
    if kind in checks and not isinstance(value, checks[kind]):
        raise AssertionError(f"{where}: {type(value).__name__}, expected {kind}")
    if "enum" in schema and value not in schema["enum"]:
        raise AssertionError(f"{where}: {value!r} not in {schema['enum']}")
    if kind == "object":
        for key in schema.get("required", []):
            if key not in value:
                raise AssertionError(f"{where}: missing {key}")
        for key, inner in schema.get("properties", {}).items():
            if key in value:
                valid(value[key], inner, components, f"{where}.{key}")
    if kind == "array":
        for n, item in enumerate(value):
            valid(item, schema.get("items", {}), components, f"{where}[{n}]")
    return True


def test_openapi_lists_every_route_and_its_schemas_hold(client):
    found = incident(client)
    document = httpx.get(harness.start() + "/api/v1/openapi.json").json()  # without signing in
    assert document["openapi"].startswith("3.") and document["info"]["version"]
    paths = document["paths"]
    for path, method in [("/api/v1/events", "get"), ("/api/v1/incidents", "get"), ("/api/v1/agents/events:batch", "post"),
                         ("/api/v1/oversight/db-access", "get"), ("/api/v1/api-tokens", "post"), ("/api/v1/openapi.json", "get")]:
        assert method in paths.get(path, {}), (path, method)
    assert not any(path.startswith("/api/v1/_test/") for path in paths)
    operations = [operation["operationId"] for item in paths.values() for operation in item.values()]
    assert len(operations) == len(set(operations)), "operationId is unique"
    events = paths["/api/v1/events"]["get"]
    assert events["x-permission"] == "read" and {"apiToken": []} in events["security"]
    assert paths["/api/v1/agents/events:batch"]["post"]["security"] == [{"agentToken": []}]
    assert paths["/api/v1/incidents/{incident_id}"]["get"]["parameters"][0]["name"] == "incident_id"
    components = document["components"]["schemas"]
    valid(client.get("/api/v1/events").json(), {"$ref": "#/components/schemas/EventList"}, components)
    valid(client.get("/api/v1/incidents").json(), {"type": "array", "items": {"$ref": "#/components/schemas/Incident"}}, components)
    valid(client.get("/api/v1/incidents/" + found["id"]).json(), {"$ref": "#/components/schemas/Incident"}, components)
    valid(client.get("/api/v1/incidents/" + "00000000-0000-4000-8000-000000000000").json(), {"$ref": "#/components/schemas/Error"}, components)


def test_api_tokens_of_external_systems(client):
    assert client.post("/api/v1/api-tokens", json={"name": "Service Desk", "permissions": ["users"]}).status_code == 422
    assert client.post("/api/v1/api-tokens", json={"name": "Service Desk", "permissions": []}).status_code == 422
    made = client.post("/api/v1/api-tokens", json={"name": "Service Desk", "permissions": ["read"], "valid_days": 30})
    assert made.status_code == 201, made.text
    token = made.json()["token"]
    assert token.startswith("dlpapi_") and made.json()["expires_at"]
    listed = client.get("/api/v1/api-tokens").json()
    assert "token" not in listed["items"][0] and "read" in listed["permissions"]
    base = harness.start()
    bearer = {"Authorization": "Bearer " + token}
    # Reading is allowed, an action on an incident and the administration are not.
    events = httpx.get(base + "/api/v1/events", headers=bearer)
    assert events.status_code == 200 and "items" in events.json()
    assert httpx.get(base + "/api/v1/reports/operational", headers=bearer).status_code == 403
    assert httpx.get(base + "/api/v1/users", headers=bearer).status_code == 403
    assert httpx.get(base + "/api/v1/auth/me", headers=bearer).status_code == 401  # the session routes are for people
    found = incident(client)
    acted = httpx.post(base + "/api/v1/incidents/" + found["id"] + "/actions", headers=bearer, json={"status": "investigating", "comment": "From the desk"})
    assert acted.status_code == 403
    # A token with the right of an investigator acts, on its own behalf in the audit log.
    desk = client.post("/api/v1/api-tokens", json={"name": "Desk " + found["number"], "permissions": ["read", "investigate"]}).json()
    acted = httpx.post(base + "/api/v1/incidents/" + found["id"] + "/actions", headers={"Authorization": "Bearer " + desk["token"]},
                       json={"status": "investigating", "comment": "Заявка в Service Desk"})
    assert acted.status_code == 200, acted.text
    log = client.get("/api/v1/audit-log", params={"q": "incident.action"}).json()
    assert any(row["actor"] == "api:Desk " + found["number"] for row in log)
    # A revoked token is refused at once; a wrong one too.
    tid = made.json()["id"]
    assert client.delete("/api/v1/api-tokens/" + tid).status_code == 200
    assert httpx.get(base + "/api/v1/events", headers=bearer).status_code == 401
    assert httpx.get(base + "/api/v1/events", headers={"Authorization": "Bearer dlpapi_wrong"}).status_code == 401
    assert any(row["action"] == "api_token.revoked" for row in client.get("/api/v1/audit-log", params={"q": "api_token"}).json())


def test_a_route_that_needs_two_rights_names_the_missing_one_to_a_token(client):
    """The verifiable coverage report is the view of the auditor (audit) taken out of the system (export): a token
    with only one of the two is refused with the name of the other, a token with both receives the signed report."""
    base = harness.start()

    def bearer(*permissions):
        made = client.post("/api/v1/api-tokens", json={"name": "Coverage " + "+".join(permissions), "permissions": list(permissions)})
        assert made.status_code == 201, made.text
        return {"Authorization": "Bearer " + made.json()["token"]}

    only_export = httpx.get(base + "/api/v1/operations/readiness/download", headers=bearer("export"))
    assert only_export.status_code == 403 and "audit" in only_export.json()["detail"], only_export.text
    only_audit = httpx.get(base + "/api/v1/operations/readiness/download", headers=bearer("audit"))
    assert only_audit.status_code == 403 and "export" in only_audit.json()["detail"], only_audit.text
    both = httpx.get(base + "/api/v1/operations/readiness/download", headers=bearer("audit", "export"))
    assert both.status_code == 200, both.text
    assert both.json()["report"]["schema"] == "university-dlp.readiness.v1"


def test_a_token_belongs_to_no_department(client):
    """A reporting system with «reports» or «export» but without «read» gets the data of every department: the rights
    of its token are its whole limit; it is not the head of a department without a name, who would see nothing."""
    base = harness.start()
    department = "Reports " + uuid4().hex[:6]
    found = incident_in(client, department)

    def bearer(*permissions):
        made = client.post("/api/v1/api-tokens", json={"name": "Reports " + "+".join(permissions), "permissions": list(permissions)})
        assert made.status_code == 201, made.text
        return {"Authorization": "Bearer " + made.json()["token"]}

    summary = httpx.get(base + "/api/v1/reports/summary", headers=bearer("reports"))
    assert summary.status_code == 200, summary.text
    assert department in [row["name"] for row in summary.json()["departments"]], summary.json()["departments"]
    assert summary.json()["endpoints"] == client.get("/api/v1/reports/summary").json()["endpoints"]
    exported = httpx.get(base + "/api/v1/reports/incidents.csv", headers=bearer("export"))
    assert exported.status_code == 200 and found["number"] in exported.text, exported.text[:500]
    assert len(exported.text.splitlines()) == len(client.get("/api/v1/reports/incidents.csv").text.splitlines())


def test_the_summary_counts_new_incidents_by_channel(client):
    """The plan of the overview marks the doors with the incidents of their channels: the severity of each new incident
    is counted under the channel of the policy that opened it, and only for the department that is asked about."""
    department = "Channels " + uuid4().hex[:6]
    asked = {"department": department}
    empty = client.get("/api/v1/reports/summary", params=asked)
    assert empty.status_code == 200, empty.text
    assert empty.json()["channel_incidents"] == {}
    found = incident_in(client, department)
    policy = next(p for p in client.get("/api/v1/policies").json() if p["id"] == found["policy_id"])
    summary = client.get("/api/v1/reports/summary", params=asked).json()
    assert summary["incidents"] == 1
    assert summary["channel_incidents"] == {policy["channel"]: {found["severity"]: 1}}


def test_a_token_is_no_person(client):
    """A token reaches the writes its rights allow, but it is no account: what is kept for each person (a notification
    read) is refused plainly, and where its name is kept as a login it fits the width of a login."""
    base = harness.start()
    found = incident_in(client, "Desk " + uuid4().hex[:6])
    notice = next(n for n in client.get("/api/v1/notifications").json() if n["incident_id"] == found["id"])
    name = "Service Desk " + "я" * 187  # the longest name a token may have: 200 characters
    made = client.post("/api/v1/api-tokens", json={"name": name, "permissions": ["read", "devices"]})
    assert made.status_code == 201, made.text
    bearer = {"Authorization": "Bearer " + made.json()["token"]}

    r = httpx.post(base + "/api/v1/notifications/" + notice["id"] + "/read", headers=bearer)
    assert r.status_code == 403 and "Токен API" in r.json()["detail"], r.text
    assert next(n for n in client.get("/api/v1/notifications").json() if n["id"] == notice["id"])["read"] is False

    login = "api:" + name[:96]
    asked = httpx.post(base + "/api/v1/approvals", headers=bearer,
                       json={"serial": "API-" + uuid4().hex[:8].upper(), "reason": "Заявка внешней системы", "expires_at": future()})
    assert asked.status_code == 201, asked.text
    assert next(a for a in client.get("/api/v1/approvals").json() if a["id"] == asked.json()["id"])["requester"] == login
    issued = httpx.post(base + "/api/v1/enrollment-tokens", headers=bearer, json={"department": "API " + uuid4().hex[:6]})
    assert issued.status_code == 200, issued.text
    assert any(row["actor"] == login for row in client.get("/api/v1/audit-log", params={"q": "approval.requested"}).json())

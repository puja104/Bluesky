from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

URL = "/api/v1/scope"


def scope_payload(**overrides) -> dict:
    payload = {
        "name": "Office LAN",
        "cidr": "192.168.1.0/24",
        "authorized_by": "Jane Owner",
        "authorization_confirmed": True,
    }
    payload.update(overrides)
    return payload


def test_create_and_read_scope(client: TestClient) -> None:
    response = client.post(URL, json=scope_payload(authorization_reference="SOW-2026-01"))
    assert response.status_code == 201
    body = response.json()
    assert body["cidr"] == "192.168.1.0/24"
    assert body["num_addresses"] == 256
    assert body["is_private"] is True
    assert body["is_active"] is True
    assert body["is_effective"] is True
    assert body["authorized_at"].endswith("Z") or "+00:00" in body["authorized_at"]

    assert client.get(f"{URL}/{body['id']}").json()["name"] == "Office LAN"
    assert [s["id"] for s in client.get(URL).json()] == [body["id"]]


def test_authorization_must_be_confirmed(client: TestClient) -> None:
    for value in (False, None):
        response = client.post(URL, json=scope_payload(authorization_confirmed=value))
        assert response.status_code == 422
    missing = scope_payload()
    del missing["authorization_confirmed"]
    assert client.post(URL, json=missing).status_code == 422


def test_authorized_by_required(client: TestClient) -> None:
    assert client.post(URL, json=scope_payload(authorized_by="  ")).status_code == 422


def test_invalid_or_oversized_networks_rejected(client: TestClient) -> None:
    response = client.post(URL, json=scope_payload(cidr="10.0.0.0/8"))
    assert response.status_code == 422
    assert "maximum allowed" in response.json()["detail"]

    response = client.post(URL, json=scope_payload(cidr="192.168.1.5/24"))
    assert response.status_code == 422
    assert "192.168.1.0/24" in response.json()["detail"]

    assert client.post(URL, json=scope_payload(cidr="nonsense")).status_code == 422


def test_duplicate_network_conflicts(client: TestClient) -> None:
    assert client.post(URL, json=scope_payload()).status_code == 201
    response = client.post(URL, json=scope_payload(name="Again"))
    assert response.status_code == 409


def test_unknown_fields_rejected(client: TestClient) -> None:
    assert client.post(URL, json=scope_payload(is_admin=True)).status_code == 422


def test_dates_validated(client: TestClient) -> None:
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    assert client.post(URL, json=scope_payload(authorized_at=future)).status_code == 422
    assert client.post(URL, json=scope_payload(expires_at=past)).status_code == 422
    # Naive datetimes (no timezone) are ambiguous and rejected.
    assert client.post(URL, json=scope_payload(expires_at="2030-01-01T00:00:00")).status_code == 422


def test_update_only_descriptive_fields(client: TestClient) -> None:
    scope_id = client.post(URL, json=scope_payload()).json()["id"]

    response = client.patch(f"{URL}/{scope_id}", json={"name": "Main office", "is_active": False})
    assert response.status_code == 200
    assert response.json()["name"] == "Main office"
    assert response.json()["is_effective"] is False

    # The network and authorization record are fixed.
    assert client.patch(f"{URL}/{scope_id}", json={"cidr": "10.0.0.0/24"}).status_code == 422
    assert client.patch(f"{URL}/{scope_id}", json={"authorized_by": "X"}).status_code == 422
    assert client.patch(f"{URL}/{scope_id}", json={"name": None}).status_code == 422


def test_delete_scope(client: TestClient) -> None:
    scope_id = client.post(URL, json=scope_payload()).json()["id"]
    assert client.delete(f"{URL}/{scope_id}").status_code == 204
    assert client.get(f"{URL}/{scope_id}").status_code == 404
    assert client.delete(f"{URL}/{scope_id}").status_code == 404


def test_scope_check(client: TestClient) -> None:
    lan = client.post(URL, json=scope_payload()).json()
    host = client.post(URL, json=scope_payload(name="VPS", cidr="203.0.113.7")).json()

    def check(ip: str) -> dict:
        response = client.get(f"{URL}/check", params={"ip": ip})
        assert response.status_code == 200
        return response.json()

    assert check("192.168.1.42") == {
        "ip_address": "192.168.1.42",
        "in_scope": True,
        "matching_scope_ids": [lan["id"]],
    }
    assert check("203.0.113.7")["matching_scope_ids"] == [host["id"]]
    assert check("192.168.2.1")["in_scope"] is False
    assert check(" 2001:DB8::1 ")["ip_address"] == "2001:db8::1"

    # Inactive entries do not authorize anything.
    client.patch(f"{URL}/{lan['id']}", json={"is_active": False})
    assert check("192.168.1.42")["in_scope"] is False

    assert client.get(f"{URL}/check", params={"ip": "not-an-ip"}).status_code == 422


def test_expired_scope_not_effective(client: TestClient) -> None:
    authorized_at = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    expires_at = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    scope_id = client.post(
        URL, json=scope_payload(authorized_at=authorized_at, expires_at=expires_at)
    ).json()["id"]

    already_past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    response = client.patch(f"{URL}/{scope_id}", json={"expires_at": already_past})
    assert response.status_code == 200
    assert response.json()["is_expired"] is True
    assert response.json()["is_effective"] is False
    in_scope = client.get(f"{URL}/check", params={"ip": "192.168.1.1"}).json()["in_scope"]
    assert in_scope is False

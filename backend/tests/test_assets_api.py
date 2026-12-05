from fastapi.testclient import TestClient

URL = "/api/v1/assets"


def make_asset(client: TestClient, **fields) -> dict:
    payload = {"ip_address": "192.168.1.10", **fields}
    response = client.post(URL, json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def test_create_asset_with_normalisation(client: TestClient) -> None:
    asset = make_asset(
        client,
        hostname="FileServer.Office.Local",
        mac_address="aa-bb-cc-dd-ee-ff",
        os_name="  Windows Server 2022 ",
        device_type="server",
        criticality="high",
        owner="",
    )
    assert asset["hostname"] == "fileserver.office.local"
    assert asset["mac_address"] == "AA:BB:CC:DD:EE:FF"
    assert asset["os_name"] == "Windows Server 2022"
    assert asset["owner"] is None
    assert asset["source"] == "manual"
    assert asset["device_type"] == "server"


def test_defaults(client: TestClient) -> None:
    asset = make_asset(client)
    assert asset["device_type"] == "unknown"
    assert asset["criticality"] == "medium"


def test_source_cannot_be_set_through_api(client: TestClient) -> None:
    for source in ("scan", "demo", "manual"):
        response = client.post(URL, json={"ip_address": "192.168.1.11", "source": source})
        assert response.status_code == 422


def test_invalid_input_rejected(client: TestClient) -> None:
    bad_payloads = [
        {"ip_address": "300.1.1.1"},
        {"ip_address": "192.168.1.12", "hostname": "bad host"},
        {"ip_address": "192.168.1.12", "mac_address": "123"},
        {"ip_address": "192.168.1.12", "device_type": "spaceship"},
        {"ip_address": "192.168.1.12", "notes": "x" * 2001},
    ]
    for payload in bad_payloads:
        assert client.post(URL, json=payload).status_code == 422, payload


def test_duplicate_ip_conflicts(client: TestClient) -> None:
    make_asset(client)
    response = client.post(URL, json={"ip_address": "192.168.1.10"})
    assert response.status_code == 409
    assert "192.168.1.10" in response.json()["detail"]


def test_list_pagination_and_filters(client: TestClient) -> None:
    for i in range(1, 6):
        make_asset(
            client,
            ip_address=f"10.0.0.{i}",
            hostname=f"host{i}.office.local",
            device_type="server" if i <= 2 else "workstation",
        )

    page = client.get(URL, params={"limit": 2, "offset": 2}).json()
    assert page["total"] == 5
    assert [a["ip_address"] for a in page["items"]] == ["10.0.0.3", "10.0.0.4"]

    servers = client.get(URL, params={"device_type": "server"}).json()
    assert servers["total"] == 2

    found = client.get(URL, params={"search": "HOST4"}).json()
    assert [a["ip_address"] for a in found["items"]] == ["10.0.0.4"]

    assert client.get(URL, params={"source": "demo"}).json()["total"] == 0
    assert client.get(URL, params={"limit": 0}).status_code == 422
    assert client.get(URL, params={"limit": 1000}).status_code == 422


def test_search_treats_wildcards_literally(client: TestClient) -> None:
    make_asset(client)
    assert client.get(URL, params={"search": "%"}).json()["total"] == 0
    assert client.get(URL, params={"search": "_"}).json()["total"] == 0


def test_update_asset(client: TestClient) -> None:
    asset = make_asset(client, hostname="old.local", notes="note")
    response = client.patch(
        f"{URL}/{asset['id']}", json={"hostname": "New.Local", "notes": None, "criticality": "low"}
    )
    assert response.status_code == 200
    updated = response.json()
    assert updated["hostname"] == "new.local"
    assert updated["notes"] is None
    assert updated["criticality"] == "low"
    assert updated["ip_address"] == "192.168.1.10"

    for body in ({"ip_address": "10.9.9.9"}, {"source": "scan"}, {"device_type": None}):
        assert client.patch(f"{URL}/{asset['id']}", json=body).status_code == 422


def test_get_and_delete_asset(client: TestClient) -> None:
    asset = make_asset(client)
    assert client.get(f"{URL}/{asset['id']}").status_code == 200
    assert client.delete(f"{URL}/{asset['id']}").status_code == 204
    assert client.get(f"{URL}/{asset['id']}").status_code == 404
    assert client.patch(f"{URL}/{asset['id']}", json={"notes": "x"}).status_code == 404

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import ConflictError
from app.models.enums import ScanStatus
from app.models.scan import Scan
from app.models.scope import ScopeTarget
from app.schemas.scan import ScanCreate
from app.services import scan_service
from tests.conftest import FakeRunner, fixture_xml

SCANS = "/api/v1/scans"
SCOPE = "/api/v1/scope"
ASSETS = "/api/v1/assets"


def add_scope(client: TestClient, cidr: str = "127.0.0.0/24", **fields) -> dict:
    payload = {
        "name": "Loopback",
        "cidr": cidr,
        "authorized_by": "Test Owner",
        "authorization_confirmed": True,
        **fields,
    }
    response = client.post(SCOPE, json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def start_scan(client: TestClient, target: str = "127.0.0.1", profile: str = "quick"):
    return client.post(SCANS, json={"target": target, "profile": profile})


# --- Authorization and validation --------------------------------------------


def test_scan_refused_without_scope(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    response = start_scan(scan_client)
    assert response.status_code == 422
    assert response.json()["detail"].startswith("127.0.0.1 is not inside an active")
    assert fake_runner.commands == []


def test_scan_refused_when_target_only_partly_in_scope(scan_client: TestClient) -> None:
    add_scope(scan_client, "127.0.0.0/25")
    assert start_scan(scan_client, "127.0.0.0/24").status_code == 422
    assert start_scan(scan_client, "127.0.0.128").status_code == 422


def test_scan_refused_for_inactive_scope(scan_client: TestClient) -> None:
    scope = add_scope(scan_client)
    scan_client.patch(f"{SCOPE}/{scope['id']}", json={"is_active": False})
    assert start_scan(scan_client).status_code == 422


def test_target_validation(scan_client: TestClient) -> None:
    add_scope(scan_client, "10.0.0.0/16")
    too_big = start_scan(scan_client, "10.0.0.0/16")
    assert too_big.status_code == 422
    assert "maximum allowed is 4,096" in too_big.json()["detail"]

    for body in (
        {"target": "10.0.0.1; rm -rf /"},
        {"target": "-sV 10.0.0.1"},
        {"target": "10.0.0.1", "profile": "aggressive"},
        {"target": "10.0.0.1", "arguments": "--script vuln"},
    ):
        assert scan_client.post(SCANS, json=body).status_code == 422, body


def test_nmap_missing_returns_503(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    add_scope(scan_client)
    fake_runner.available = False
    response = start_scan(scan_client)
    assert response.status_code == 503
    assert "Nmap is not installed" in response.json()["detail"]


# --- Running scans and storing results --------------------------------------


def test_quick_scan_end_to_end(
    scan_client: TestClient, fake_runner: FakeRunner, test_settings: Settings
) -> None:
    scope = add_scope(scan_client)

    response = start_scan(scan_client)
    assert response.status_code == 202
    scan_id = response.json()["id"]

    # The runner received the fixed profile arguments, target last.
    [command] = fake_runner.commands
    assert command[0] == "/usr/bin/nmap"
    assert command[-1] == "127.0.0.1"
    assert "-sT" in command and "-F" in command

    scan = scan_client.get(f"{SCANS}/{scan_id}").json()
    assert scan["status"] == "completed"
    assert scan["scope_target_id"] == scope["id"]
    assert scan["scope_cidr"] == "127.0.0.0/24"
    assert scan["scope_authorized_by"] == "Test Owner"
    assert scan["command_line"] == " ".join(command)
    assert scan["nmap_version"] == "7.94SVN"
    assert (scan["hosts_up"], scan["open_ports"]) == (1, 1)
    assert scan["error_message"] is None

    [host] = scan["hosts"]
    assert host["ip_address"] == "127.0.0.1"
    assert host["hostname"] == "localhost"
    [port] = host["ports"]
    assert port["port"] == 8080
    assert port["product"] == "SimpleHTTPServer"
    assert port["detection_method"] == "probed"

    # Raw Nmap XML is kept as evidence.
    raw_file = test_settings.scan_output_dir / scan["raw_output_file"]
    assert raw_file.read_text(encoding="utf-8") == fixture_xml("localhost_quick.xml")

    # The host was added to the inventory as a scan-discovered asset.
    asset = scan_client.get(f"{ASSETS}/{host['asset_id']}").json()
    assert asset["source"] == "scan"
    assert asset["ip_address"] == "127.0.0.1"
    assert asset["hostname"] == "localhost"

    services = scan_client.get(f"{ASSETS}/{asset['id']}/services").json()
    assert services["scan_id"] == scan_id
    assert [p["port"] for p in services["ports"]] == [8080]


def test_scan_never_overwrites_manual_asset_data(scan_client: TestClient) -> None:
    add_scope(scan_client)
    manual = scan_client.post(
        ASSETS, json={"ip_address": "127.0.0.1", "hostname": "my-laptop", "os_name": "Mine"}
    ).json()

    scan_id = start_scan(scan_client).json()["id"]

    asset = scan_client.get(f"{ASSETS}/{manual['id']}").json()
    assert asset["source"] == "manual"
    assert asset["hostname"] == "my-laptop"
    assert asset["os_name"] == "Mine"
    # last_seen only moves forward. The recorded fixture finished before this
    # asset was created, so last_seen keeps its value here.
    assert asset["last_seen"] == manual["last_seen"]
    assert scan_client.get(ASSETS).json()["total"] == 1

    # The scan result is linked to the existing asset rather than a duplicate.
    [host] = scan_client.get(f"{SCANS}/{scan_id}").json()["hosts"]
    assert host["asset_id"] == manual["id"]


def test_discovery_scan_adds_every_live_host(
    scan_client: TestClient, fake_runner: FakeRunner
) -> None:
    fake_runner.output = fixture_xml("loopback_discovery.xml")
    add_scope(scan_client)

    scan = scan_client.get(
        f"{SCANS}/{start_scan(scan_client, '127.0.0.0/30', 'discovery').json()['id']}"
    ).json()
    assert scan["status"] == "completed"
    assert scan["hosts_up"] == 4
    assert scan["open_ports"] == 0

    assets = scan_client.get(ASSETS, params={"source": "scan"}).json()
    assert assets["total"] == 4

    # A discovery scan has no port information.
    services = scan_client.get(f"{ASSETS}/{assets['items'][0]['id']}/services").json()
    assert services == {
        "asset_id": assets["items"][0]["id"],
        "scan_id": None,
        "scanned_at": None,
        "ports": [],
    }


def test_nmap_failure_recorded(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    add_scope(scan_client)
    fake_runner.error = "Failed to open device eth0"

    scan = scan_client.get(f"{SCANS}/{start_scan(scan_client).json()['id']}").json()
    assert scan["status"] == "failed"
    assert scan["error_message"] == "Failed to open device eth0"
    assert scan["finished_at"] is not None
    assert scan_client.get(ASSETS).json()["total"] == 0


def test_unreadable_output_recorded(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    add_scope(scan_client)
    fake_runner.output = "this is not xml"
    scan = scan_client.get(f"{SCANS}/{start_scan(scan_client).json()['id']}").json()
    assert scan["status"] == "failed"
    assert "Could not read Nmap output" in scan["error_message"]


def test_scope_rechecked_before_running(
    db_session: Session, test_settings: Settings, fake_runner: FakeRunner
) -> None:
    scope = ScopeTarget(
        name="Loopback",
        cidr="127.0.0.0/24",
        authorized_by="Owner",
        authorized_at=datetime.now(UTC),
        is_active=True,
    )
    db_session.add(scope)
    db_session.commit()

    scan = scan_service.create_scan(
        db_session, ScanCreate(target="127.0.0.1"), test_settings, fake_runner
    )
    scope.is_active = False  # authorization withdrawn while the scan waited
    db_session.commit()

    factory = lambda: Session(db_session.get_bind())  # noqa: E731
    scan_service.execute_scan(factory, scan.id, fake_runner, test_settings)

    db_session.expire_all()
    stored = db_session.get(Scan, scan.id)
    assert stored.status == ScanStatus.FAILED
    assert "no longer inside an active authorized scope" in stored.error_message
    assert fake_runner.commands == []


def test_interrupted_scans_marked_failed(db_session: Session) -> None:
    for status in (ScanStatus.PENDING, ScanStatus.RUNNING, ScanStatus.COMPLETED):
        db_session.add(
            Scan(
                target="127.0.0.1",
                profile="quick",
                status=status,
                scope_cidr="127.0.0.0/24",
                scope_authorized_by="Owner",
            )
        )
    db_session.commit()

    assert scan_service.mark_interrupted_scans(db_session) == 2
    statuses = sorted(s.status for s in db_session.query(Scan))
    assert statuses == [ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.FAILED]


# --- Listing, deleting and metadata ----------------------------------------------


def test_list_and_filter_scans(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    add_scope(scan_client)
    start_scan(scan_client)
    fake_runner.error = "boom"
    start_scan(scan_client)

    page = scan_client.get(SCANS).json()
    assert page["total"] == 2
    assert page["items"][0]["id"] > page["items"][1]["id"]  # newest first
    assert "hosts" not in page["items"][0]

    failed = scan_client.get(SCANS, params={"status": "failed"}).json()
    assert [s["status"] for s in failed["items"]] == ["failed"]


def test_delete_scan_keeps_assets(scan_client: TestClient) -> None:
    add_scope(scan_client)
    scan_id = start_scan(scan_client).json()["id"]

    assert scan_client.delete(f"{SCANS}/{scan_id}").status_code == 204
    assert scan_client.get(f"{SCANS}/{scan_id}").status_code == 404
    assert scan_client.get(ASSETS).json()["total"] == 1


def test_running_scan_cannot_be_deleted(db_session: Session) -> None:
    scan = Scan(
        target="127.0.0.1",
        profile="quick",
        status=ScanStatus.RUNNING,
        scope_cidr="127.0.0.0/24",
        scope_authorized_by="Owner",
    )
    db_session.add(scan)
    db_session.commit()
    with pytest.raises(ConflictError):
        scan_service.delete_scan(db_session, scan.id)


def test_deleting_scope_keeps_scan_history(scan_client: TestClient) -> None:
    scope = add_scope(scan_client)
    scan_id = start_scan(scan_client).json()["id"]
    scan_client.delete(f"{SCOPE}/{scope['id']}")

    scan = scan_client.get(f"{SCANS}/{scan_id}").json()
    assert scan["scope_target_id"] is None
    assert scan["scope_cidr"] == "127.0.0.0/24"


def test_profiles_and_engine(scan_client: TestClient) -> None:
    profiles = scan_client.get(f"{SCANS}/profiles").json()
    assert [p["name"] for p in profiles] == ["discovery", "quick", "standard"]
    assert profiles[0]["nmap_arguments"][0] == "-sn"

    assert scan_client.get(f"{SCANS}/engine").json() == {"available": True, "version": "7.94SVN"}

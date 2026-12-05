from datetime import datetime

import pytest

from app.scanning.parser import NmapParseError, parse_nmap_xml
from tests.conftest import fixture_xml

# --- Real Nmap output (see tests/fixtures/nmap/README.md) --------------------


def test_real_quick_scan() -> None:
    result = parse_nmap_xml(fixture_xml("localhost_quick.xml"))

    assert result.nmap_version == "7.94SVN"
    assert result.exit_status == "success"
    assert result.hosts_up == 1
    assert isinstance(result.started_at, datetime)
    assert "-sT -F -sV --version-light" in result.command_line

    [host] = result.hosts
    assert host.ip_address == "127.0.0.1"
    assert host.hostname == "localhost"
    assert host.mac_address is None

    [service] = host.services
    assert (service.port, service.protocol, service.state) == (8080, "tcp", "open")
    assert service.service_name == "http"
    assert service.product == "SimpleHTTPServer"
    assert service.version == "0.6"
    assert service.detection_method == "probed"
    assert service.confidence == 10
    assert service.cpes == ["cpe:/a:python:simplehttpserver:0.6"]


def test_real_discovery_scan() -> None:
    result = parse_nmap_xml(fixture_xml("loopback_discovery.xml"))
    assert result.hosts_up == 4
    assert [h.ip_address for h in result.hosts] == [
        "127.0.0.0",
        "127.0.0.1",
        "127.0.0.2",
        "127.0.0.3",
    ]
    assert all(h.services == [] for h in result.hosts)


# --- Synthetic snippets for cases loopback cannot produce --------------------
# Hand-written test input, not scan results. Addresses are from RFC 5737.

SYNTHETIC = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sT 192.0.2.0/30" start="1796490000" version="7.94SVN">
  <host><status state="down" reason="no-response"/>
    <address addr="192.0.2.1" addrtype="ipv4"/></host>
  <host><status state="up" reason="arp-response"/>
    <address addr="192.0.2.2" addrtype="ipv4"/>
    <address addr="00:11:22:AA:BB:CC" addrtype="mac" vendor="Example Vendor"/>
    <hostnames>
      <hostname name="ptr.example" type="PTR"/>
      <hostname name="typed.example" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6p1" ostype="Linux"
                 method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:9.6p1</cpe>
          <cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
      <port protocol="tcp" portid="3389"><state state="filtered" reason="no-response"/>
        <service name="ms-wbt-server" method="table" conf="3"/></port>
    </ports>
    <os><osmatch name="Linux 5.0 - 5.14" accuracy="95"/>
        <osmatch name="Linux 4.15" accuracy="90"/></os>
  </host>
  <runstats><finished time="1796490060" exit="success"/><hosts up="1" down="1" total="2"/>
  </runstats>
</nmaprun>"""


def test_synthetic_host_details() -> None:
    result = parse_nmap_xml(SYNTHETIC)
    assert (result.hosts_up, result.hosts_down) == (1, 1)

    [host] = result.hosts  # the down host is skipped
    assert host.ip_address == "192.0.2.2"
    assert host.hostname == "typed.example"
    assert host.mac_address == "00:11:22:AA:BB:CC"
    assert host.mac_vendor == "Example Vendor"
    assert host.os_guess == "Linux 5.0 - 5.14"  # highest-accuracy OS match

    ssh, rdp = host.services
    assert ssh.cpes == ["cpe:/a:openbsd:openssh:9.6p1", "cpe:/o:linux:linux_kernel"]
    assert rdp.state == "filtered"
    assert rdp.detection_method == "table"
    assert rdp.product is None


def test_os_falls_back_to_service_ostype() -> None:
    xml = SYNTHETIC.replace('<os><osmatch name="Linux 5.0 - 5.14" accuracy="95"/>', "<os>")
    xml = xml.replace('<osmatch name="Linux 4.15" accuracy="90"/>', "")
    assert parse_nmap_xml(xml).hosts[0].os_guess == "Linux"


def test_error_exit_reported() -> None:
    xml = """<nmaprun version="7.94SVN"><runstats>
      <finished time="1796490060" exit="error" errormsg="Failed to resolve target"/>
      </runstats></nmaprun>"""
    result = parse_nmap_xml(xml)
    assert result.exit_status == "error"
    assert result.error_message == "Failed to resolve target"
    assert result.hosts == []


@pytest.mark.parametrize("xml", ["", "not xml", "<html></html>", "<nmaprun>"])
def test_invalid_output_rejected(xml: str) -> None:
    with pytest.raises(NmapParseError):
        parse_nmap_xml(xml)


def test_entity_expansion_attack_rejected() -> None:
    malicious = """<?xml version="1.0"?>
<!DOCTYPE nmaprun [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>
<nmaprun version="&b;"></nmaprun>"""
    with pytest.raises(NmapParseError):
        parse_nmap_xml(malicious)

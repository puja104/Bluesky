import pytest

from app.core.validators import (
    normalize_hostname,
    normalize_ip_address,
    normalize_mac_address,
    parse_network,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("192.168.1.10", "192.168.1.10"),
        (" 10.0.0.1 ", "10.0.0.1"),
        ("2001:DB8::1", "2001:db8::1"),
    ],
)
def test_ip_address_normalised(raw: str, expected: str) -> None:
    assert normalize_ip_address(raw) == expected


@pytest.mark.parametrize(
    "raw", ["", "999.1.1.1", "192.168.1", "192.168.001.1", "0.0.0.0", "224.0.0.1", "abc"]
)
def test_ip_address_rejected(raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_ip_address(raw)


def test_network_single_host_becomes_slash_32() -> None:
    assert str(parse_network("10.0.0.5", 65_536)) == "10.0.0.5/32"


def test_network_with_host_bits_suggests_fix() -> None:
    with pytest.raises(ValueError, match="did you mean '192.168.1.0/24'"):
        parse_network("192.168.1.5/24", 65_536)


def test_network_size_limit() -> None:
    assert parse_network("10.1.0.0/16", 65_536).num_addresses == 65_536
    with pytest.raises(ValueError, match="maximum allowed is 65,536"):
        parse_network("10.0.0.0/15", 65_536)


@pytest.mark.parametrize("raw", ["0.0.0.0/8", "224.0.0.0/24", "240.0.0.0/24", "not-a-net"])
def test_network_rejected(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_network(raw, 2**32)


def test_hostname() -> None:
    assert normalize_hostname("FileServer.Office.Local.") == "fileserver.office.local"
    for bad in ["-bad.example", "bad_.example", "a" * 64, "has space", "a..b"]:
        with pytest.raises(ValueError):
            normalize_hostname(bad)


@pytest.mark.parametrize(
    "raw", ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "aabbccddeeff"]
)
def test_mac_formats(raw: str) -> None:
    assert normalize_mac_address(raw) == "AA:BB:CC:DD:EE:FF"


def test_mac_rejected() -> None:
    with pytest.raises(ValueError):
        normalize_mac_address("aa:bb:cc:dd:ee")

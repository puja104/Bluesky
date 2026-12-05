"""Profiles and the process runner. These tests start harmless local
processes (the Python interpreter), never Nmap."""

import sys

import pytest

from app.scanning.profiles import COMMON_ARGS, PROFILES, ScanProfile, build_command
from app.scanning.runner import NmapRunner, ScanExecutionError


def test_build_command_uses_fixed_arguments_and_target_last() -> None:
    command = build_command("/usr/bin/nmap", ScanProfile.QUICK, "192.168.1.0/24")
    assert command == [
        "/usr/bin/nmap",
        *PROFILES[ScanProfile.QUICK].args,
        *COMMON_ARGS,
        "192.168.1.0/24",
    ]
    assert "-oX" in command and command[command.index("-oX") + 1] == "-"


def test_profiles_never_use_scripts_or_file_output() -> None:
    for spec in PROFILES.values():
        arguments = [*spec.args, *COMMON_ARGS]
        assert not any(a.startswith(("--script", "-sC", "-oN", "-oG", "-oA")) for a in arguments)


def test_build_command_rejects_option_like_target() -> None:
    with pytest.raises(ValueError):
        build_command("/usr/bin/nmap", ScanProfile.QUICK, "--script=evil")


def test_missing_executable() -> None:
    runner = NmapRunner("/nonexistent/nmap")
    assert runner.info().available is False
    with pytest.raises(ScanExecutionError, match="not installed"):
        runner.run(["/nonexistent/nmap", "-sn", "127.0.0.1"], timeout=5)


def test_nonzero_exit_reports_first_error_line() -> None:
    script = "import sys; sys.stderr.write('\\nFailed to open device\\nmore\\n'); sys.exit(1)"
    with pytest.raises(ScanExecutionError, match="^Failed to open device$"):
        NmapRunner().run([sys.executable, "-c", script], timeout=10)


def test_timeout() -> None:
    with pytest.raises(ScanExecutionError, match="did not finish within 1 seconds"):
        NmapRunner().run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=1)


def test_returns_stdout() -> None:
    output = NmapRunner().run([sys.executable, "-c", "print('<nmaprun/>')"], timeout=10)
    assert output.strip() == "<nmaprun/>"

"""Running the nmap executable.

``NmapRunner`` is the only code that starts a process. It never uses a
shell, always applies a timeout, and turns every failure into a
``ScanExecutionError`` with a message that is safe to show to users.
Tests replace it with a fake runner that returns recorded output.
"""

import logging
import re
import shutil
import subprocess  # noqa: S404  (needed to run nmap; used without a shell)
from dataclasses import dataclass
from typing import Protocol

logger = logging.getLogger("securestart.scanning")

_VERSION_PATTERN = re.compile(r"Nmap version (\S+)")


class ScanExecutionError(Exception):
    """Nmap could not be run or did not finish successfully."""


@dataclass(frozen=True)
class EngineInfo:
    available: bool
    path: str | None
    version: str | None


class ScanRunner(Protocol):
    def info(self) -> EngineInfo: ...

    def run(self, args: list[str], timeout: int) -> str:
        """Run the command and return its standard output (Nmap XML)."""
        ...


class NmapRunner:
    def __init__(self, configured_path: str | None = None) -> None:
        self._configured_path = configured_path

    def find_executable(self) -> str | None:
        if self._configured_path:
            return shutil.which(self._configured_path)
        return shutil.which("nmap")

    def info(self) -> EngineInfo:
        path = self.find_executable()
        if path is None:
            return EngineInfo(available=False, path=None, version=None)
        try:
            result = subprocess.run(  # noqa: S603  (fixed arguments, no shell)
                [path, "--version"], capture_output=True, text=True, timeout=15, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            return EngineInfo(available=False, path=path, version=None)
        match = _VERSION_PATTERN.search(result.stdout)
        return EngineInfo(available=True, path=path, version=match.group(1) if match else None)

    def run(self, args: list[str], timeout: int) -> str:
        logger.info("Running: %s", " ".join(args))
        try:
            result = subprocess.run(  # noqa: S603  (arguments built from fixed profiles)
                args, capture_output=True, text=True, timeout=timeout, check=False
            )
        except FileNotFoundError:
            raise ScanExecutionError("Nmap is not installed or could not be found") from None
        except subprocess.TimeoutExpired:
            raise ScanExecutionError(f"The scan did not finish within {timeout} seconds") from None
        except OSError as exc:
            logger.exception("Could not start nmap")
            raise ScanExecutionError(f"Nmap could not be started ({exc.strerror})") from None

        if result.returncode != 0:
            logger.error("nmap exited with %s: %s", result.returncode, result.stderr.strip())
            raise ScanExecutionError(_first_line(result.stderr) or "Nmap reported an error")
        return result.stdout


def _first_line(text: str, limit: int = 300) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:limit]
    return ""

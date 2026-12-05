"""Background execution of scans.

Scans can take minutes, so the API answers immediately (status
``pending``) and a small thread pool runs them. ``max_concurrent_scans``
limits how many run at once; the rest wait their turn.

This is deliberately simple and runs inside the API process. A restart
interrupts running scans, which are then marked as failed on start-up.
A separate job queue can replace this later without changing the API.
"""

import logging
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.scanning.runner import ScanRunner
from app.services.scan_service import execute_scan

logger = logging.getLogger("securestart.scanning")


class ScanExecutor:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        runner: ScanRunner,
        settings: Settings,
        *,
        synchronous: bool = False,
    ) -> None:
        self.session_factory = session_factory
        self.runner = runner
        self.settings = settings
        # Tests run scans synchronously so results are ready immediately.
        self.synchronous = synchronous
        self._pool = (
            None
            if synchronous
            else ThreadPoolExecutor(
                max_workers=settings.max_concurrent_scans, thread_name_prefix="scan"
            )
        )

    def submit(self, scan_id: int) -> None:
        if self._pool is None:
            self._execute(scan_id)
        else:
            self._pool.submit(self._execute, scan_id)

    def _execute(self, scan_id: int) -> None:
        try:
            execute_scan(self.session_factory, scan_id, self.runner, self.settings)
        except Exception:
            logger.exception("Scan %s could not be executed", scan_id)

    def shutdown(self) -> None:
        if self._pool is not None:
            self._pool.shutdown(wait=False, cancel_futures=True)

"""Background jobs (scans, vulnerability assessments).

Long-running work is handed to a small thread pool so API requests return
immediately. ``max_workers`` limits how many jobs run at once; the rest
wait their turn.

This runs inside the API process. A restart interrupts running jobs, which
are marked as failed on start-up. A dedicated job queue could replace this
later without changing the API.
"""

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger("securestart.background")


class BackgroundExecutor:
    def __init__(self, max_workers: int, *, synchronous: bool = False) -> None:
        # Tests run jobs synchronously so results are ready immediately.
        self.synchronous = synchronous
        self._pool = (
            None
            if synchronous
            else ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="job")
        )

    def submit(self, job: Callable[..., None], *args: object) -> None:
        if self._pool is None:
            self._run(job, *args)
        else:
            self._pool.submit(self._run, job, *args)

    @staticmethod
    def _run(job: Callable[..., None], *args: object) -> None:
        try:
            job(*args)
        except Exception:
            # Jobs record their own failures; this only catches bugs.
            logger.exception("Background job %s failed", getattr(job, "__name__", job))

    def shutdown(self) -> None:
        if self._pool is not None:
            self._pool.shutdown(wait=False, cancel_futures=True)

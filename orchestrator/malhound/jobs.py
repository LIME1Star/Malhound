"""Background job runner.

Analysis work runs on worker threads so callers (the Tauri command layer)
never block the GUI. Each job is a row in the jobs table with status and
progress, and supports cooperative cancellation via threading.Event.
"""
from __future__ import annotations

import json
import threading
import traceback
from typing import Callable

from .db import Store


class JobCanceled(Exception):
    pass


class JobContext:
    def __init__(self, store: Store, job_id: int, cancel: threading.Event):
        self.store = store
        self.job_id = job_id
        self._cancel = cancel

    def progress(self, frac: float, detail: str = "") -> None:
        self.store.job_update(self.job_id, progress=max(0.0, min(1.0, frac)),
                              detail=detail)

    def check_canceled(self) -> None:
        if self._cancel.is_set():
            raise JobCanceled()


class JobRunner:
    def __init__(self, store: Store):
        self.store = store
        self._cancels: dict[int, threading.Event] = {}
        self._lock = threading.Lock()

    def submit(self, kind: str, target_type: str, target_id: int,
               fn: Callable[[JobContext], None]) -> int:
        job_id = self.store.job_create(kind, target_type, target_id)
        cancel = threading.Event()
        with self._lock:
            self._cancels[job_id] = cancel
        ctx = JobContext(self.store, job_id, cancel)

        def run() -> None:
            self.store.job_update(job_id, status="running")
            try:
                result = fn(ctx)
            except JobCanceled:
                self.store.job_update(job_id, status="canceled",
                                      detail="canceled by analyst")
            except Exception:
                self.store.job_update(job_id, status="failed",
                                      detail=traceback.format_exc(limit=5))
            else:
                # The result rides in the job detail so async callers can
                # pick it up from list_jobs once the job completes.
                detail = None
                if result is not None:
                    try:
                        detail = json.dumps(result, default=str)[:4000]
                    except (TypeError, ValueError):
                        detail = str(result)[:4000]
                self.store.job_update(job_id, status="completed",
                                      progress=1.0, detail=detail)
            finally:
                with self._lock:
                    self._cancels.pop(job_id, None)

        threading.Thread(target=run, daemon=True,
                         name=f"malhound-job-{job_id}").start()
        return job_id

    def cancel(self, job_id: int) -> bool:
        with self._lock:
            ev = self._cancels.get(job_id)
        if ev:
            ev.set()
            return True
        return False

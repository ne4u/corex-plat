"""Reads the JSON logs that the policy agent writes for the backend to learn from."""

import json
import logging
import os
from collections.abc import Callable
from itertools import islice
from typing import Any, BinaryIO

from sqlalchemy.exc import DataError, DBAPIError, IntegrityError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

logger = logging.getLogger(__name__)

# Lines that are saved together.
BATCH = 1_000

# Classes of Postgres errors that are about what is saved: data, constraints, and
# limits such as the length of a value in an index.
_DATA_ERRORS = ("22", "23", "54")


def _data_is_at_fault(exc: Exception) -> bool:
    """Whether saving the same again would fail again, while other data could be saved."""
    if isinstance(exc, DBAPIError):
        code = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
        return code[:2] in _DATA_ERRORS if code else isinstance(exc, (DataError, IntegrityError))
    return not isinstance(exc, (PoolTimeoutError, OSError))


def _parse(line: bytes) -> dict[str, Any] | None:
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    return entry if isinstance(entry, dict) else None


class LogTail:
    """Hands the new lines of a log to ``save``, which has to save all of them or raise.

    The place in the log only moves past what was saved, so that nothing is lost
    while the database cannot be reached. An entry that the database refuses is
    skipped. The agent renames a full log to ``.1``, so an outage may last until
    the log was full twice.
    """

    def __init__(
        self,
        path: str,
        state_path: str,
        save: Callable[[list[dict[str, Any]]], None],
        stopped: Callable[[], bool] = lambda: False,
    ):
        self.path = path
        self.state_path = state_path
        self.offset = 0
        self.inode = 0  # of the file that the offset is for
        self._save = save
        self._stopped = stopped
        self._saved = 0
        self._skipped = 0
        self._reason: object = None
        try:
            with open(state_path) as handle:
                state = json.load(handle)
            self.offset, self.inode = int(state.get("offset", 0)), int(state.get("inode", 0))
        except OSError, ValueError, TypeError, AttributeError:
            pass

    def drain(self) -> int:
        """Save all new lines, and return how many there were."""
        self._saved, self._skipped = 0, 0
        try:
            with open(self.path, "rb") as log:
                stat = os.fstat(log.fileno())
                if self.inode and stat.st_ino != self.inode:
                    if not self._drain_renamed():
                        return self._saved
                    self.offset = 0
                self.inode = stat.st_ino
                if stat.st_size < self.offset:
                    self.offset = 0
                self._read(log)
        except FileNotFoundError:
            pass
        except OSError as exc:
            logger.error("Error reading %s: %s", self.path, exc)
        finally:
            # In one line, as requests could fill the log of the server otherwise.
            if self._skipped:
                logger.warning("Skipped %d samples from %s, the last one: %s", self._skipped, self.path, self._reason)
        return self._saved

    def _drain_renamed(self) -> bool:
        """Read the rest of the log after it was renamed. True if nothing is left of it."""
        try:
            with open(self.path + ".1", "rb") as log:
                return os.fstat(log.fileno()).st_ino != self.inode or self._read(log)
        except FileNotFoundError:
            return True

    def _read(self, log: BinaryIO) -> bool:
        """Save from the offset to the end. True if it got there."""
        while not self._stopped():
            log.seek(self.offset)
            lines = list(islice(log, BATCH))
            if lines and not lines[-1].endswith(b"\n"):
                lines.pop()  # The agent is still writing it.
            if not lines:
                return True
            try:
                if not self._save_lines(lines):
                    return False
            finally:
                self._write_state()
        return False

    def _save_lines(self, lines: list[bytes]) -> bool:
        """False if the database has to be asked again later."""
        entries = [entry for entry in map(_parse, lines) if entry is not None]
        try:
            if entries:
                self._save(entries)
                self._saved += len(entries)
        except Exception as exc:
            reason = getattr(exc, "orig", None) or exc
            if not _data_is_at_fault(exc):
                logger.error("Could not save samples from %s, trying again later: %s", self.path, reason)
                return False
            if len(lines) > 1:
                half = len(lines) // 2
                return self._save_lines(lines[:half]) and self._save_lines(lines[half:])
            self._skipped += 1
            self._reason = reason
        self.offset += sum(map(len, lines))
        return True

    def _write_state(self) -> None:
        tmp = self.state_path + ".tmp"
        try:
            with open(tmp, "w") as handle:
                json.dump({"offset": self.offset, "inode": self.inode}, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.state_path)
        except OSError as exc:
            logger.error("Error writing %s: %s", self.state_path, exc)

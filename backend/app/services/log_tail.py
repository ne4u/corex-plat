"""Reads the logs of the policy agent and the MCP gateway into the database."""

import json
import logging
import os
from collections.abc import Callable, Iterator
from itertools import islice
from typing import Any, BinaryIO

from sqlalchemy.exc import DataError, DBAPIError, IntegrityError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from . import tail_state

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


class LogReader:
    """Hands what ``parse`` makes of the lines of a log to ``save``, which has to
    save all of it or raise.

    It stops while the database cannot be reached, and skips what the database
    refuses. ``parse`` returns None for a line that is of no interest.
    """

    def __init__(
        self,
        path: str,
        parse: Callable[[bytes], Any],
        save: Callable[[list[Any]], None],
        stopped: Callable[[], bool] = lambda: False,
    ):
        self.path = path
        self.saved = 0
        self.at_end = True
        self._parse = parse
        self._save = save
        self._stopped = stopped
        self._skipped = 0
        self._reason: object = None

    def read(self, log: BinaryIO, offset: int) -> Iterator[int]:
        """Save everything from ``offset`` on. Yields how far that is, for the caller to keep."""
        self.at_end = False
        while not self._stopped():
            log.seek(offset)
            lines = list(islice(log, BATCH))
            if lines and not lines[-1].endswith(b"\n"):
                lines.pop()  # It is still being written.
            if not lines:
                self.at_end = True
                return
            size = self._save_lines(lines)
            offset += size
            yield offset
            if size < _size(lines):
                return

    def _save_lines(self, lines: list[bytes]) -> int:
        """Returns the size of the lines that are done. The others have to wait for the database."""
        try:
            entries = [entry for entry in map(self._parse, lines) if entry is not None]
            if entries:
                self._save(entries)
                self.saved += len(entries)
        except Exception as exc:
            reason = getattr(exc, "orig", None) or exc
            if not _data_is_at_fault(exc):
                logger.error("Could not save entries of %s, trying again later: %s", self.path, reason)
                return 0
            if len(lines) > 1:
                first, second = lines[: len(lines) // 2], lines[len(lines) // 2 :]
                done = self._save_lines(first)
                return done + self._save_lines(second) if done == _size(first) else done
            self._skipped += 1
            self._reason = reason
        return _size(lines)

    def report(self) -> None:
        """Log what was skipped: in one line, as requests could fill the log of the server otherwise."""
        if self._skipped:
            logger.warning("Skipped %d entries of %s, the last one: %s", self._skipped, self.path, self._reason)


def _size(lines: list[bytes]) -> int:
    return sum(map(len, lines))


def parse_object(line: bytes) -> dict[str, Any] | None:
    """A JSON object that is not empty."""
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    return entry if entry and isinstance(entry, dict) else None


class LogTail:
    """Saves the new lines of a log with JSON objects, and keeps its place in there.

    The place only moves past what was saved, so that nothing is lost while the
    database cannot be reached. The agent renames a full log to ``.1``, so an
    outage may last until the log was full twice.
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
        try:
            with open(state_path) as handle:
                state = json.load(handle)
            self.offset, self.inode = int(state.get("offset", 0)), int(state.get("inode", 0))
        except OSError, ValueError, TypeError, AttributeError:
            pass

    def drain(self) -> int:
        """Save all new lines, and return how many there were."""
        reader = LogReader(self.path, parse_object, self._save, self._stopped)
        try:
            with open(self.path, "rb") as log:
                stat = os.fstat(log.fileno())
                if self.inode and stat.st_ino != self.inode:
                    self._drain_renamed(reader)
                    if not reader.at_end:
                        return reader.saved
                    self.offset = 0
                self.inode = stat.st_ino
                if stat.st_size < self.offset:
                    self.offset = 0
                self._read(reader, log)
        except FileNotFoundError:
            pass
        except OSError as exc:
            logger.error("Error reading %s: %s", self.path, exc)
        finally:
            reader.report()
        return reader.saved

    def _drain_renamed(self, reader: LogReader) -> None:
        """Read the rest of the log after it was renamed."""
        try:
            with open(self.path + ".1", "rb") as log:
                if os.fstat(log.fileno()).st_ino == self.inode:
                    self._read(reader, log)
        except FileNotFoundError:
            pass

    def _read(self, reader: LogReader, log: BinaryIO) -> None:
        for self.offset in reader.read(log, self.offset):
            self._write_state()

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


def drain_pair(
    path: str, state_path: str, parse: Callable[[bytes], Any], save: Callable[[list[Any]], None]
) -> bool:
    """Save the new lines of ``path.1`` and then those of ``path``.

    Like ``LogTail``, but with a place in both files (see ``tail_state``), as their
    writer may go on in a log after it was renamed. False if there are lines left
    that have to wait for the database.
    """
    rotated = path + ".1"
    if not os.path.exists(path) and not os.path.exists(rotated):
        return True
    state = tail_state.reconcile(tail_state.read_offsets(state_path), path, rotated)
    reader = LogReader(path, parse, save)
    for key, name in (("rotated", rotated), ("live", path)):
        try:
            with open(name, "rb") as log:
                if os.fstat(log.fileno()).st_size < state.get(key, 0):
                    logger.warning("%s is shorter than what was read of it; starting over", name)
                    state[key] = 0
                for state[key] in reader.read(log, state.get(key, 0)):
                    tail_state.write_offsets(state_path, state)
        except FileNotFoundError:
            state[key] = 0
        if not reader.at_end:
            break
    tail_state.write_offsets(state_path, state)
    reader.report()
    return reader.at_end

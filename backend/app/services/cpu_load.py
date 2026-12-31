"""Environment CPU utilization for the Metrics ``cpu_load`` series.

The chart is labeled as a 0–100 percent of CoreX CPU. Angie's ``/status/``
tree has no CPU field, so this module samples a real counter the API
process can read in the compose deployment.

Source order:

1. ``host_proc_stat`` — ``/proc/stat`` ``cpu`` line. Linux containers can
   read this without a host ``/proc`` mount; the counters are the host's
   (all cores), which is the load the Metrics chart is meant to show.
2. ``cgroup`` — this container's CPU accounting (cgroup v2 ``cpu.stat``
   ``usage_usec``, else cgroup v1 ``cpuacct.usage``). Used only when
   ``/proc/stat`` is unreadable. This is container CPU, not host CPU.
3. ``docker_stats`` — Docker Engine stats for this container via
   ``/var/run/docker.sock``. Last resort when neither proc nor cgroup
   files are readable. Also container CPU.

A percent needs two counter samples. The first sample stores counters and
returns no percent. A missing source returns no percent. Callers must not
treat that absence as a measured 0% load.
"""

from __future__ import annotations

import logging
import os
import socket
import time
from dataclasses import dataclass
from typing import Any

from ..core.config import get_settings
from ..core.valkey_client import cache_get, cache_set

logger = logging.getLogger(__name__)

SOURCE_HOST_PROC_STAT = "host_proc_stat"
SOURCE_CGROUP = "cgroup"
SOURCE_DOCKER_STATS = "docker_stats"

PROC_STAT_PATH = "/proc/stat"
CGROUP_V2_CPU_STAT = "/sys/fs/cgroup/cpu.stat"
CGROUP_V1_CPUACCT_USAGE = "/sys/fs/cgroup/cpuacct/cpuacct.usage"
CGROUP_V1_CPUACCT_USAGE_ALT = "/sys/fs/cgroup/cpu,cpuacct/cpuacct.usage"
DOCKER_SOCK_PATH = "/var/run/docker.sock"

# Live dashboard / get_stats polls and stored Metrics snapshots keep separate
# baselines so a dashboard poll cannot shorten the interval a history point averages.
LIVE_BASELINE_KEY = "corex:cpu_load:baseline"
METRICS_BASELINE_KEY = "corex:cpu_load:baseline:metrics"
_BASELINE_TTL = 3600

# Process-local copy covers a Valkey outage, same pattern as dropped-connection alerts.
_local_baselines: dict[str, dict[str, Any]] = {}


@dataclass(frozen=True)
class CpuSample:
    """One CPU observation.

    ``percent`` is a real 0–100 utilization when two counters were available.
    ``percent is None`` means no measured load (first sample, missing source,
    or counters that did not advance). ``source`` names the counter file or
    API that was used, even on a first sample.
    """

    percent: float | None
    source: str | None


def reset_cpu_sampler() -> None:
    """Drop in-process baseline state. Tests call this between cases."""
    _local_baselines.clear()


def clamp_cpu_percent(value: float) -> float:
    return max(0.0, min(100.0, value))


def cpu_percent_from_idle_delta(
    prev_idle: int,
    prev_total: int,
    idle: int,
    total: int,
) -> float | None:
    """Host busy percent from two ``/proc/stat`` idle/total tick samples."""
    delta_total = total - prev_total
    delta_idle = idle - prev_idle
    if delta_total <= 0 or delta_idle < 0 or delta_idle > delta_total:
        return None
    busy = delta_total - delta_idle
    return clamp_cpu_percent(100.0 * busy / delta_total)


def cpu_percent_from_usage_delta(
    prev_usage: int,
    usage: int,
    prev_time_ns: int,
    time_ns: int,
    ncpus: int,
) -> float | None:
    """Container CPU percent from a usage counter and wall time.

    ``usage`` and ``prev_usage`` are nanoseconds. ``ncpus`` is the host CPU
    count so the result is a share of the whole machine, on a 0–100 scale.
    """
    delta_usage = usage - prev_usage
    delta_time = time_ns - prev_time_ns
    if delta_usage < 0 or delta_time <= 0 or ncpus <= 0:
        return None
    return clamp_cpu_percent(100.0 * delta_usage / (delta_time * ncpus))


def parse_proc_stat(text: str) -> tuple[int, int] | None:
    """Return ``(idle_ticks, total_ticks)`` from a ``/proc/stat`` dump.

    Idle includes iowait. Guest and guest_nice are already counted in user
    and nice, so they are left out of the total.
    """
    for line in text.splitlines():
        if not line.startswith("cpu "):
            continue
        parts = line.split()
        if len(parts) < 5:
            return None
        try:
            fields = [int(value) for value in parts[1:9]]
        except ValueError:
            return None
        idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
        return idle, sum(fields)
    return None


def parse_cgroup_v2_usage_usec(text: str) -> int | None:
    for line in text.splitlines():
        if line.startswith("usage_usec"):
            parts = line.split()
            if len(parts) < 2:
                return None
            try:
                return int(parts[1])
            except ValueError:
                return None
    return None


def _read_text(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


def _ncpus() -> int:
    count = os.cpu_count() or 1
    return count if count > 0 else 1


def _read_host_proc_counters() -> dict[str, Any] | None:
    text = _read_text(PROC_STAT_PATH)
    if text is None:
        return None
    parsed = parse_proc_stat(text)
    if parsed is None:
        return None
    idle, total = parsed
    return {"source": SOURCE_HOST_PROC_STAT, "idle": idle, "total": total}


def _read_cgroup_counters() -> dict[str, Any] | None:
    now_ns = time.time_ns()
    text = _read_text(CGROUP_V2_CPU_STAT)
    if text is not None:
        usage_usec = parse_cgroup_v2_usage_usec(text)
        if usage_usec is not None:
            return {
                "source": SOURCE_CGROUP,
                "usage_ns": usage_usec * 1000,
                "time_ns": now_ns,
                "ncpus": _ncpus(),
            }
    for path in (CGROUP_V1_CPUACCT_USAGE, CGROUP_V1_CPUACCT_USAGE_ALT):
        raw = _read_text(path)
        if raw is None:
            continue
        try:
            usage_ns = int(raw.strip())
        except ValueError:
            continue
        return {
            "source": SOURCE_CGROUP,
            "usage_ns": usage_ns,
            "time_ns": now_ns,
            "ncpus": _ncpus(),
        }
    return None


def _docker_stats_allowed() -> bool:
    runtime = os.environ.get("COREX_RUNTIME", getattr(get_settings(), "COREX_RUNTIME", "auto"))
    if str(runtime).lower() == "none":
        return False
    return os.path.exists(DOCKER_SOCK_PATH)


def _container_lookup_names() -> list[str]:
    names: list[str] = []
    hostname = socket.gethostname()
    if hostname:
        names.append(hostname)
    for candidate in (
        os.environ.get("HOSTNAME", ""),
        "api",
    ):
        if candidate and candidate not in names:
            names.append(candidate)
    return names


def _read_docker_counters() -> dict[str, Any] | None:
    """Read this container's CPU usage from the Docker Engine stats API."""
    if not _docker_stats_allowed():
        return None
    try:
        import docker
    except ImportError:
        return None
    client = None
    try:
        client = docker.from_env()
        container = None
        for name in _container_lookup_names():
            try:
                container = client.containers.get(name)
                break
            except Exception:
                continue
        if container is None:
            return None
        # one_shot returns immediately; this module keeps the previous counters.
        try:
            payload = container.stats(stream=False, one_shot=True)
        except TypeError:
            payload = container.stats(stream=False)
        cpu_stats = payload.get("cpu_stats") or {}
        usage = ((cpu_stats.get("cpu_usage") or {}).get("total_usage"))
        system = cpu_stats.get("system_cpu_usage")
        online = cpu_stats.get("online_cpus") or _ncpus()
        if usage is None:
            return None
        now_ns = time.time_ns()
        counters: dict[str, Any] = {
            "source": SOURCE_DOCKER_STATS,
            "usage_ns": int(usage),
            "time_ns": now_ns,
            "ncpus": int(online) if int(online) > 0 else _ncpus(),
        }
        if system is not None:
            counters["system_ns"] = int(system)
        return counters
    except Exception as exc:
        logger.debug("docker stats CPU sample failed: %s", exc)
        return None
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                logger.debug("docker client close failed", exc_info=True)


def read_cpu_counters() -> dict[str, Any] | None:
    """Return the best available CPU counters, or None if no source works."""
    return _read_host_proc_counters() or _read_cgroup_counters() or _read_docker_counters()


def _load_baseline(baseline_key: str) -> dict[str, Any] | None:
    shared = cache_get(baseline_key)
    if isinstance(shared, dict) and shared.get("source"):
        return shared
    local = _local_baselines.get(baseline_key)
    if local and local.get("source"):
        return dict(local)
    return None


def _store_baseline(baseline_key: str, baseline: dict[str, Any]) -> None:
    _local_baselines[baseline_key] = dict(baseline)
    cache_set(baseline_key, baseline, ttl=_BASELINE_TTL)


def _percent_from_counters(previous: dict[str, Any], current: dict[str, Any]) -> float | None:
    source = current.get("source")
    if previous.get("source") != source:
        return None
    if source == SOURCE_HOST_PROC_STAT:
        return cpu_percent_from_idle_delta(
            int(previous["idle"]),
            int(previous["total"]),
            int(current["idle"]),
            int(current["total"]),
        )
    if source == SOURCE_DOCKER_STATS and "system_ns" in previous and "system_ns" in current:
        delta_usage = int(current["usage_ns"]) - int(previous["usage_ns"])
        delta_system = int(current["system_ns"]) - int(previous["system_ns"])
        if delta_usage < 0 or delta_system <= 0:
            return None
        # system_cpu_usage already sums every host CPU, so this is the
        # container's share of the machine on a 0–100 scale.
        return clamp_cpu_percent(100.0 * delta_usage / delta_system)
    if source in (SOURCE_CGROUP, SOURCE_DOCKER_STATS):
        return cpu_percent_from_usage_delta(
            int(previous["usage_ns"]),
            int(current["usage_ns"]),
            int(previous["time_ns"]),
            int(current["time_ns"]),
            int(current.get("ncpus") or previous.get("ncpus") or _ncpus()),
        )
    return None


def sample_environment_cpu(baseline_key: str = LIVE_BASELINE_KEY) -> CpuSample:
    """Sample CoreX environment CPU. First sample has ``percent is None``.

    ``baseline_key`` selects which previous counters to compare against.
    Live polls and stored Metrics snapshots use different keys.
    """
    current = read_cpu_counters()
    if current is None:
        return CpuSample(percent=None, source=None)

    previous = _load_baseline(baseline_key)
    percent: float | None = None
    same_source = previous is not None and previous.get("source") == current.get("source")
    if previous is not None:
        try:
            percent = _percent_from_counters(previous, current)
        except (KeyError, TypeError, ValueError):
            percent = None
        if percent is None and same_source and previous.get("percent") is not None:
            # Same source, but no new delta (same-tick re-read or counters
            # that did not advance). Keep the last measured percent rather
            # than inventing a spike or a drop to 0. A source change must
            # not reuse the previous percent: a host reading is not a
            # container sample.
            try:
                percent = clamp_cpu_percent(float(previous["percent"]))
            except (TypeError, ValueError):
                percent = None

    stored = dict(current)
    if percent is not None:
        stored["percent"] = percent
    elif same_source and previous is not None and previous.get("percent") is not None:
        stored["percent"] = previous["percent"]
    _store_baseline(baseline_key, stored)
    return CpuSample(percent=percent, source=str(current["source"]))

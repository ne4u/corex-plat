"""Tests for environment CPU sampling used by Metrics ``cpu_load``."""

import pytest
from app.core import valkey_client
from app.services import cpu_load, haproxy_stats, stats


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    monkeypatch.setattr(valkey_client, "_get_client", lambda: None)
    cpu_load.reset_cpu_sampler()
    yield
    cpu_load.reset_cpu_sampler()


def _write_proc_stat(path, idle, total_busy, iowait=0):
    """Write a ``/proc/stat`` dump whose idle+iowait and busy ticks are known.

    ``total_busy`` is user+nice+system+irq+softirq+steal. Idle is split so
    iowait is counted in the idle side of the utilization formula.
    """
    user = total_busy
    path.write_text(
        f"cpu  {user} 0 0 {idle} {iowait} 0 0 0 0 0\n"
        "cpu0 0 0 0 0 0 0 0 0 0 0\n"
    )


def test_parse_proc_stat_counts_iowait_as_idle():
    parsed = cpu_load.parse_proc_stat("cpu  10 0 10 70 10 0 0 0 0 0\ncpu0 1 0 0 1 0 0 0 0\n")
    assert parsed == (80, 100)


def test_delta_calculation_from_proc_stat_ticks():
    # Previous: idle 80 / total 100. Now: idle 90 / total 200.
    # Busy delta 90, total delta 100 → 90%.
    assert cpu_load.cpu_percent_from_idle_delta(80, 100, 90, 200) == pytest.approx(90.0)


def test_delta_clamps_to_0_100():
    assert cpu_load.clamp_cpu_percent(-4.0) == 0.0
    assert cpu_load.clamp_cpu_percent(140.0) == 100.0
    # Idle grew faster than total (corrupt counters) is rejected, not clamped
    # into a fake busy spike.
    assert cpu_load.cpu_percent_from_idle_delta(10, 100, 50, 120) is None
    # Usage that would exceed the machine is clamped.
    assert cpu_load.cpu_percent_from_usage_delta(0, 3_000_000_000, 0, 1_000_000_000, 1) == 100.0


def test_first_proc_sample_does_not_invent_a_percent(tmp_path, monkeypatch):
    proc = tmp_path / "stat"
    _write_proc_stat(proc, idle=800, total_busy=200)
    monkeypatch.setattr(cpu_load, "PROC_STAT_PATH", str(proc))
    monkeypatch.setattr(cpu_load, "CGROUP_V2_CPU_STAT", str(tmp_path / "missing-cgroup"))
    monkeypatch.setattr(cpu_load, "CGROUP_V1_CPUACCT_USAGE", str(tmp_path / "missing-v1"))
    monkeypatch.setattr(cpu_load, "CGROUP_V1_CPUACCT_USAGE_ALT", str(tmp_path / "missing-v1-alt"))

    first = cpu_load.sample_environment_cpu()
    assert first.source == cpu_load.SOURCE_HOST_PROC_STAT
    assert first.percent is None

    _write_proc_stat(proc, idle=850, total_busy=350)
    second = cpu_load.sample_environment_cpu()
    assert second.source == cpu_load.SOURCE_HOST_PROC_STAT
    # idle 800→850 (+50), busy 200→350 (+150), total +200 → 75%
    assert second.percent == pytest.approx(75.0)


def test_missing_source_returns_no_percent(tmp_path, monkeypatch):
    monkeypatch.setattr(cpu_load, "PROC_STAT_PATH", str(tmp_path / "no-proc"))
    monkeypatch.setattr(cpu_load, "CGROUP_V2_CPU_STAT", str(tmp_path / "no-cgroup"))
    monkeypatch.setattr(cpu_load, "CGROUP_V1_CPUACCT_USAGE", str(tmp_path / "no-v1"))
    monkeypatch.setattr(cpu_load, "CGROUP_V1_CPUACCT_USAGE_ALT", str(tmp_path / "no-v1-alt"))
    monkeypatch.setattr(cpu_load, "_docker_stats_allowed", lambda: False)

    sample = cpu_load.sample_environment_cpu()
    assert sample.percent is None
    assert sample.source is None
    assert stats.cpu_load_sample({}) is None
    assert stats._compute_cpu_load({}) == 0.0


def test_cgroup_is_used_when_proc_stat_is_unreadable(tmp_path, monkeypatch):
    cgroup = tmp_path / "cpu.stat"
    cgroup.write_text("usage_usec 1000\nuser_usec 400\nsystem_usec 600\n")
    monkeypatch.setattr(cpu_load, "PROC_STAT_PATH", str(tmp_path / "no-proc"))
    monkeypatch.setattr(cpu_load, "CGROUP_V2_CPU_STAT", str(cgroup))
    monkeypatch.setattr(cpu_load, "_ncpus", lambda: 1)
    times = iter([1_000_000_000, 2_000_000_000])
    monkeypatch.setattr(cpu_load.time, "time_ns", lambda: next(times))

    first = cpu_load.sample_environment_cpu()
    assert first.source == cpu_load.SOURCE_CGROUP
    assert first.percent is None

    cgroup.write_text("usage_usec 501000\nuser_usec 400\nsystem_usec 600\n")
    second = cpu_load.sample_environment_cpu()
    assert second.source == cpu_load.SOURCE_CGROUP
    # 500_000 usec = 0.5s of CPU over 1s wall on 1 CPU → 50%
    assert second.percent == pytest.approx(50.0)


def test_docker_stats_is_last_resort(monkeypatch):
    monkeypatch.setattr(cpu_load, "_read_host_proc_counters", lambda: None)
    monkeypatch.setattr(cpu_load, "_read_cgroup_counters", lambda: None)
    samples = iter(
        [
            {
                "source": cpu_load.SOURCE_DOCKER_STATS,
                "usage_ns": 1_000,
                "system_ns": 10_000,
                "time_ns": 1,
                "ncpus": 2,
            },
            {
                "source": cpu_load.SOURCE_DOCKER_STATS,
                "usage_ns": 2_000,
                "system_ns": 20_000,
                "time_ns": 2,
                "ncpus": 2,
            },
        ]
    )
    monkeypatch.setattr(cpu_load, "_read_docker_counters", lambda: next(samples))

    first = cpu_load.sample_environment_cpu()
    assert first.source == cpu_load.SOURCE_DOCKER_STATS
    assert first.percent is None

    second = cpu_load.sample_environment_cpu()
    assert second.source == cpu_load.SOURCE_DOCKER_STATS
    # delta usage 1000 / delta system 10000 → 10% of host CPU
    assert second.percent == pytest.approx(10.0)


def test_process_info_stores_cpu_load_from_sample(monkeypatch):
    monkeypatch.setattr(stats, "_fetch_status", lambda path="": {"angie": {}, "connections": {}, "http": {}})
    monkeypatch.setattr(stats, "_connection_capacity", lambda: 100)
    samples = iter(
        [
            cpu_load.CpuSample(percent=None, source=cpu_load.SOURCE_HOST_PROC_STAT),
            cpu_load.CpuSample(percent=42.5, source=cpu_load.SOURCE_HOST_PROC_STAT),
        ]
    )
    monkeypatch.setattr(stats, "sample_environment_cpu", lambda **kwargs: next(samples))

    first = stats.get_process_info()
    assert "CpuLoad" not in first
    assert first["CpuLoadSource"] == cpu_load.SOURCE_HOST_PROC_STAT
    assert stats.cpu_load_sample(first) is None
    assert stats._compute_cpu_load(first) == 0.0

    second = stats.get_process_info()
    assert second["CpuLoad"] == "42.5"
    assert second["CpuLoadSource"] == cpu_load.SOURCE_HOST_PROC_STAT
    assert stats._compute_cpu_load(second) == pytest.approx(42.5)


def test_haproxy_process_info_stores_the_environment_cpu_sample(monkeypatch):
    monkeypatch.setattr("app.services.proxy_engine.is_haproxy", lambda: True)
    monkeypatch.setattr(haproxy_stats, "rows", list)
    monkeypatch.setattr(
        haproxy_stats,
        "info",
        lambda: {"Pid": "9", "Version": "3.5.2", "CurrConns": "4", "Maxconn": "100", "Idle_pct": "10"},
    )
    samples = iter(
        [
            cpu_load.CpuSample(percent=None, source=cpu_load.SOURCE_HOST_PROC_STAT),
            cpu_load.CpuSample(percent=18.0, source=cpu_load.SOURCE_HOST_PROC_STAT),
        ]
    )
    monkeypatch.setattr(stats, "sample_environment_cpu", lambda **kwargs: next(samples))

    first = stats.get_process_info()
    assert first["Name"] == "HAProxy"
    assert first["Idle_pct"] == "10"
    assert "CpuLoad" not in first
    assert stats._compute_cpu_load(first) == 0.0

    second = stats.get_process_info(metrics_snapshot=True)
    assert second["Name"] == "HAProxy"
    assert second["CpuLoad"] == "18.0"
    assert second["CpuLoadSource"] == cpu_load.SOURCE_HOST_PROC_STAT
    assert stats._compute_cpu_load(second) == pytest.approx(18.0)


def test_haproxy_cpu_load_is_sampled_when_show_info_is_empty(monkeypatch):
    monkeypatch.setattr("app.services.proxy_engine.is_haproxy", lambda: True)
    monkeypatch.setattr(haproxy_stats, "info", lambda: {})
    monkeypatch.setattr(
        stats,
        "sample_environment_cpu",
        lambda **kwargs: cpu_load.CpuSample(percent=7.5, source=cpu_load.SOURCE_CGROUP),
    )

    info = stats.get_process_info()
    assert info["CpuLoad"] == "7.5"
    assert stats._compute_cpu_load(info) == pytest.approx(7.5)


def test_compute_cpu_load_clamps_stored_value():
    assert stats._compute_cpu_load({"CpuLoad": "150"}) == 100.0
    assert stats._compute_cpu_load({"CpuLoad": "-3"}) == 0.0
    assert stats.cpu_load_sample({"CpuLoad": "0"}) == 0.0
    assert stats.cpu_load_sample({"Idle_pct": "20"}) is None


def test_reused_percent_is_not_carried_across_a_source_change(tmp_path, monkeypatch):
    proc = tmp_path / "stat"
    cgroup = tmp_path / "cpu.stat"
    _write_proc_stat(proc, idle=800, total_busy=200)
    monkeypatch.setattr(cpu_load, "PROC_STAT_PATH", str(proc))
    monkeypatch.setattr(cpu_load, "CGROUP_V2_CPU_STAT", str(cgroup))
    monkeypatch.setattr(cpu_load, "CGROUP_V1_CPUACCT_USAGE", str(tmp_path / "missing-v1"))
    monkeypatch.setattr(cpu_load, "CGROUP_V1_CPUACCT_USAGE_ALT", str(tmp_path / "missing-v1-alt"))
    monkeypatch.setattr(cpu_load, "_ncpus", lambda: 1)

    cpu_load.sample_environment_cpu()
    _write_proc_stat(proc, idle=850, total_busy=350)
    host = cpu_load.sample_environment_cpu()
    assert host.source == cpu_load.SOURCE_HOST_PROC_STAT
    assert host.percent == pytest.approx(75.0)

    proc.unlink()
    cgroup.write_text("usage_usec 1000\nuser_usec 400\nsystem_usec 600\n")
    switched = cpu_load.sample_environment_cpu()
    assert switched.source == cpu_load.SOURCE_CGROUP
    assert switched.percent is None


def test_stored_metrics_use_a_separate_baseline(tmp_path, monkeypatch):
    proc = tmp_path / "stat"
    _write_proc_stat(proc, idle=800, total_busy=200)
    monkeypatch.setattr(cpu_load, "PROC_STAT_PATH", str(proc))
    monkeypatch.setattr(cpu_load, "CGROUP_V2_CPU_STAT", str(tmp_path / "missing-cgroup"))
    monkeypatch.setattr(cpu_load, "CGROUP_V1_CPUACCT_USAGE", str(tmp_path / "missing-v1"))
    monkeypatch.setattr(cpu_load, "CGROUP_V1_CPUACCT_USAGE_ALT", str(tmp_path / "missing-v1-alt"))
    monkeypatch.setattr(stats, "_fetch_status", lambda path="": {"angie": {}, "connections": {}, "http": {}})
    monkeypatch.setattr(stats, "_connection_capacity", lambda: 100)

    live_first = stats.get_process_info()
    assert "CpuLoad" not in live_first

    _write_proc_stat(proc, idle=850, total_busy=350)
    live_second = stats.get_process_info()
    assert live_second["CpuLoad"] == "75.0"

    metrics_first = stats.get_process_info(metrics_snapshot=True)
    assert "CpuLoad" not in metrics_first
    assert metrics_first["CpuLoadSource"] == cpu_load.SOURCE_HOST_PROC_STAT

    _write_proc_stat(proc, idle=900, total_busy=500)
    metrics_second = stats.get_process_info(metrics_snapshot=True)
    # Metrics baseline is the first metrics sample (idle 850 / busy 350),
    # not the live dashboard sample. idle +50, busy +150, total +200 → 75%.
    assert metrics_second["CpuLoad"] == "75.0"

    live_third = stats.get_process_info()
    # Live baseline is the second live sample (idle 850 / busy 350).
    # idle 850→900 (+50), busy 350→500 (+150), total +200 → 75%.
    assert live_third["CpuLoad"] == "75.0"


def test_docker_lookup_does_not_include_angie_container_name(monkeypatch):
    monkeypatch.setenv("ANGIE_CONTAINER_NAME", "angie")
    monkeypatch.setenv("HOSTNAME", "api-host")
    monkeypatch.setattr(cpu_load.socket, "gethostname", lambda: "api-host")
    names = cpu_load._container_lookup_names()
    assert "angie" not in names
    assert "api" in names
    assert "api-host" in names

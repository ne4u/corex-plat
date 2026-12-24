//! Process status shared between the loader thread and the HTTP server, and
//! the Prometheus/JSON renderers (pure, unit-tested).

use corex_xdp::types::{Stat, STAT_NAMES};

#[derive(Debug, Clone, Default)]
pub struct IfaceStatus {
    pub name: String,
    /// "native", "generic" or "offload" as the kernel reports it, or "unknown"
    /// while not attached.
    pub mode: String,
    /// The pinned link was updated in place instead of re-created.
    pub replaced: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Status {
    pub started_unix: u64,
    pub pin_dir: String,
    /// `uname -r` of the host kernel (the backend's preflight reads it).
    pub kernel: String,
    pub ifaces: Vec<IfaceStatus>,
    pub last_error: Option<String>,
    pub sampled_drops: u64,
    /// Seconds spent in the last expiry sweep loop iteration (liveness).
    pub last_sweep_unix: u64,
}

impl Status {
    pub fn attached(&self) -> usize {
        self.ifaces.iter().filter(|i| i.error.is_none()).count()
    }

    pub fn healthy(&self) -> bool {
        self.attached() > 0
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Prometheus text exposition.
pub fn render_metrics(
    status: &Status,
    stats: Option<&[Stat]>,
    occupancy: Option<&[(&'static str, u32, u32)]>,
) -> String {
    let mut o = String::new();
    o.push_str(
        "# HELP corex_xdp_up 1 when the XDP program is attached to at least one interface.\n",
    );
    o.push_str("# TYPE corex_xdp_up gauge\n");
    o.push_str(&format!("corex_xdp_up {}\n", u8::from(status.healthy())));
    o.push_str(
        "# HELP corex_xdp_iface_attached Interface attachment (value 1) labelled by mode.\n",
    );
    o.push_str("# TYPE corex_xdp_iface_attached gauge\n");
    for i in &status.ifaces {
        o.push_str(&format!(
            "corex_xdp_iface_attached{{iface=\"{}\",mode=\"{}\"}} {}\n",
            esc(&i.name),
            esc(&i.mode),
            u8::from(i.error.is_none())
        ));
    }
    if let Some(stats) = stats {
        o.push_str("# HELP corex_xdp_packets_total Packets by program decision.\n");
        o.push_str("# TYPE corex_xdp_packets_total counter\n");
        for (i, s) in stats.iter().enumerate() {
            o.push_str(&format!(
                "corex_xdp_packets_total{{reason=\"{}\"}} {}\n",
                STAT_NAMES[i], s.packets
            ));
        }
        o.push_str("# HELP corex_xdp_bytes_total Bytes by program decision.\n");
        o.push_str("# TYPE corex_xdp_bytes_total counter\n");
        for (i, s) in stats.iter().enumerate() {
            o.push_str(&format!(
                "corex_xdp_bytes_total{{reason=\"{}\"}} {}\n",
                STAT_NAMES[i], s.bytes
            ));
        }
    }
    if let Some(occ) = occupancy {
        o.push_str(
            "# HELP corex_xdp_map_entries Entries per map.\n# TYPE corex_xdp_map_entries gauge\n",
        );
        for (name, used, _) in occ {
            o.push_str(&format!("corex_xdp_map_entries{{map=\"{name}\"}} {used}\n"));
        }
        o.push_str("# HELP corex_xdp_map_capacity Capacity per map.\n# TYPE corex_xdp_map_capacity gauge\n");
        for (name, _, cap) in occ {
            o.push_str(&format!("corex_xdp_map_capacity{{map=\"{name}\"}} {cap}\n"));
        }
    }
    o.push_str(
        "# HELP corex_xdp_sampled_drops_total Sampled drop events read from the ring buffer.\n",
    );
    o.push_str("# TYPE corex_xdp_sampled_drops_total counter\n");
    o.push_str(&format!(
        "corex_xdp_sampled_drops_total {}\n",
        status.sampled_drops
    ));
    o
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Compact JSON for `/status` (consumed by the policy agent debug API).
pub fn render_status_json(
    status: &Status,
    stats: Option<&[Stat]>,
    occupancy: Option<&[(&'static str, u32, u32)]>,
) -> String {
    let ifaces: Vec<String> = status
        .ifaces
        .iter()
        .map(|i| {
            format!(
                "{{\"name\":{},\"mode\":{},\"replaced\":{},\"error\":{}}}",
                json_str(&i.name),
                json_str(&i.mode),
                i.replaced,
                i.error.as_deref().map_or("null".to_string(), json_str)
            )
        })
        .collect();
    let stats_json = stats.map_or("null".to_string(), |s| {
        let items: Vec<String> = s
            .iter()
            .enumerate()
            .map(|(i, v)| {
                format!(
                    "{}:{{\"packets\":{},\"bytes\":{}}}",
                    json_str(STAT_NAMES[i]),
                    v.packets,
                    v.bytes
                )
            })
            .collect();
        format!("{{{}}}", items.join(","))
    });
    let occ_json = occupancy.map_or("null".to_string(), |o| {
        let items: Vec<String> = o
            .iter()
            .map(|(n, u, c)| format!("{}:{{\"entries\":{u},\"capacity\":{c}}}", json_str(n)))
            .collect();
        format!("{{{}}}", items.join(","))
    });
    format!(
        "{{\"healthy\":{},\"started_unix\":{},\"pin_dir\":{},\"kernel\":{},\"ifaces\":[{}],\"last_error\":{},\"sampled_drops\":{},\"stats\":{},\"maps\":{}}}",
        status.healthy(),
        status.started_unix,
        json_str(&status.pin_dir),
        json_str(&status.kernel),
        ifaces.join(","),
        status.last_error.as_deref().map_or("null".to_string(), json_str),
        status.sampled_drops,
        stats_json,
        occ_json
    )
}

/// Atomically publish `json` (tmp file + rename) so a reader never sees a
/// partial document.
pub fn write_status_file(path: &std::path::Path, json: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> Status {
        Status {
            started_unix: 1,
            pin_dir: "/sys/fs/bpf/corex-xdp".into(),
            kernel: "6.1.0-test".into(),
            ifaces: vec![
                IfaceStatus {
                    name: "eth0".into(),
                    mode: "native".into(),
                    replaced: false,
                    error: None,
                },
                IfaceStatus {
                    name: "ens\"5".into(),
                    mode: "generic".into(),
                    replaced: true,
                    error: Some("boom\nline".into()),
                },
            ],
            last_error: None,
            sampled_drops: 7,
            last_sweep_unix: 0,
        }
    }

    #[test]
    fn health_requires_one_attached_iface() {
        assert!(status().healthy());
        assert!(!Status::default().healthy());
        let mut s = status();
        s.ifaces.remove(0);
        assert!(!s.healthy());
    }

    #[test]
    fn metrics_contain_counters_and_escape_labels() {
        let stats: Vec<Stat> = (0..13)
            .map(|i| Stat {
                packets: i,
                bytes: i * 100,
            })
            .collect();
        let occ = [("ban_v4", 3u32, 100u32)];
        let m = render_metrics(&status(), Some(&stats), Some(&occ));
        assert!(m.contains("corex_xdp_up 1\n"));
        assert!(m.contains("corex_xdp_iface_attached{iface=\"eth0\",mode=\"native\"} 1"));
        assert!(m.contains("iface=\"ens\\\"5\""));
        assert!(m.contains("corex_xdp_packets_total{reason=\"drop_ban\"} 2\n"));
        assert!(m.contains("corex_xdp_bytes_total{reason=\"drop_ban\"} 200\n"));
        assert!(m.contains("corex_xdp_map_entries{map=\"ban_v4\"} 3\n"));
        assert!(m.contains("corex_xdp_map_capacity{map=\"ban_v4\"} 100\n"));
        assert!(m.contains("corex_xdp_sampled_drops_total 7\n"));
        // Without map access the counters are simply absent, not zero.
        let m = render_metrics(&Status::default(), None, None);
        assert!(m.contains("corex_xdp_up 0") && !m.contains("packets_total{"));
    }

    #[test]
    fn status_file_is_replaced_atomically() {
        let dir = std::env::temp_dir().join(format!("xdpg-status-{}", std::process::id()));
        let path = dir.join("nested").join("status.json");
        write_status_file(&path, "{\"a\":1}").unwrap();
        write_status_file(&path, "{\"a\":2}").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":2}");
        assert!(!path.with_extension("json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_json_is_valid_shape() {
        let j = render_status_json(&status(), None, None);
        assert!(j.starts_with("{\"healthy\":true,"));
        assert!(j.contains("\"error\":\"boom\\nline\""));
        assert!(j.contains("\"stats\":null"));
        assert!(j.contains("\"kernel\":\"6.1.0-test\""));
        assert!(!j.contains('\n'));
        assert_eq!(status().last_sweep_unix, 0);
    }
}

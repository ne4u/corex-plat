//! Static allowlist the sidecar owns (loopback/private ranges plus operator
//! management CIDRs). Entries carry no `FLAG_DYNAMIC`, so the policy agent's
//! reconcile never prunes them and `clear_dynamic` keeps them.

use std::collections::HashSet;
use std::io;

use corex_xdp::types::{FLAG_DYNAMIC, REASON_BASELINE};
use corex_xdp::{NetSet, SyncReport, XdpMaps};
use ipnet::IpNet;

/// Make the baseline (non-dynamic) allow entries equal `desired`.
pub fn sync_baseline_allow(maps: &mut XdpMaps, desired: &[IpNet]) -> io::Result<SyncReport> {
    let mut rep = SyncReport::default();
    let want: HashSet<IpNet> = desired.iter().map(|n| n.trunc()).collect();
    let existing = maps.list_nets(NetSet::Allow)?;
    for net in &want {
        let current = existing.iter().find(|(n, _)| n == net).map(|(_, v)| *v);
        match current {
            Some(v)
                if v.flags & FLAG_DYNAMIC == 0
                    && v.reason == REASON_BASELINE
                    && v.expires_ns == 0 => {}
            // An agent-managed entry for the same prefix is promoted to
            // baseline: the sidecar's safety net must not depend on the agent.
            _ => match maps.put_net(NetSet::Allow, *net, None, 0, REASON_BASELINE) {
                Ok(()) if current.is_some() => rep.updated += 1,
                Ok(()) => rep.added += 1,
                Err(e) => {
                    rep.errors += 1;
                    rep.last_error = Some(e.to_string());
                }
            },
        }
    }
    for (net, v) in existing {
        if v.flags & FLAG_DYNAMIC == 0 && !want.contains(&net) {
            match maps.del_net(NetSet::Allow, net) {
                Ok(true) => rep.removed += 1,
                Ok(false) => {}
                Err(e) => {
                    rep.errors += 1;
                    rep.last_error = Some(e.to_string());
                }
            }
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use corex_xdp::mem::MemSource;
    use std::time::Duration;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn baseline_is_idempotent_and_prunes_only_static_entries() {
        let src = MemSource::new();
        let mut m = XdpMaps::new(Box::new(src), Duration::from_secs(3600));
        let rep = sync_baseline_allow(&mut m, &[net("10.0.0.0/8"), net("203.0.113.7/32")]).unwrap();
        assert_eq!((rep.added, rep.updated, rep.removed), (2, 0, 0));
        let rep = sync_baseline_allow(&mut m, &[net("10.0.0.0/8"), net("203.0.113.7/32")]).unwrap();
        assert_eq!((rep.added, rep.updated, rep.removed), (0, 0, 0));

        // An agent-managed (dynamic) allow entry is not pruned by a baseline sync...
        m.put_net(NetSet::Allow, net("198.51.100.0/24"), None, FLAG_DYNAMIC, 9)
            .unwrap();
        let rep = sync_baseline_allow(&mut m, &[net("10.0.0.0/8")]).unwrap();
        assert_eq!(rep.removed, 1, "stale static 203.0.113.7/32 removed");
        let left: Vec<_> = m
            .list_nets(NetSet::Allow)
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(left.contains(&net("198.51.100.0/24")) && left.contains(&net("10.0.0.0/8")));

        // ...but is promoted when the baseline lists the same prefix.
        let rep =
            sync_baseline_allow(&mut m, &[net("10.0.0.0/8"), net("198.51.100.0/24")]).unwrap();
        assert_eq!(rep.updated, 1);
        let v = m
            .list_nets(NetSet::Allow)
            .unwrap()
            .into_iter()
            .find(|(n, _)| *n == net("198.51.100.0/24"))
            .unwrap()
            .1;
        assert_eq!(v.flags & FLAG_DYNAMIC, 0);
    }
}

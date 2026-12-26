//! Static allowlist the sidecar owns (loopback/private ranges plus operator
//! management CIDRs). Entries carry no `FLAG_DYNAMIC`, so the policy agent's
//! reconcile never prunes them and `clear_dynamic` keeps them.

use std::collections::HashSet;
use std::io;
use std::time::Duration;

use corex_xdp::types::{FLAG_DYNAMIC, REASON_BASELINE};
use corex_xdp::{NetSet, SyncReport, XdpMaps};
use ipnet::IpNet;

/// How long an entry stays that is no longer in the baseline. The operator may
/// have allowed it in the UI too, and the agent notices that it has to write it
/// itself only with its next reconcile (every 30 s).
const HANDOVER: Duration = Duration::from_secs(120);

/// Make the baseline (non-dynamic) allow entries equal `desired`. Others are
/// left to the agent, which keeps or removes them, and lapse without one.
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
    let now = maps.now_ns();
    for (net, v) in existing {
        if want.contains(&net) {
            continue;
        }
        let res = if v.flags & FLAG_DYNAMIC == 0 {
            maps.put_net(
                NetSet::Allow,
                net,
                Some(HANDOVER),
                FLAG_DYNAMIC,
                REASON_BASELINE,
            )
            .map(|()| true)
        } else if v.is_expired(now) {
            maps.del_net(NetSet::Allow, net).map(|_| false)
        } else {
            continue;
        };
        match res {
            Ok(left_baseline) => rep.removed += usize::from(left_baseline),
            Err(e) => {
                rep.errors += 1;
                rep.last_error = Some(e.to_string());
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
        let mut m = XdpMaps::new(Box::new(src.clone()), Duration::from_secs(3600));
        let rep = sync_baseline_allow(&mut m, &[net("10.0.0.0/8"), net("203.0.113.7/32")]).unwrap();
        assert_eq!((rep.added, rep.updated, rep.removed), (2, 0, 0));
        let rep = sync_baseline_allow(&mut m, &[net("10.0.0.0/8"), net("203.0.113.7/32")]).unwrap();
        assert_eq!((rep.added, rep.updated, rep.removed), (0, 0, 0));

        // An agent-managed (dynamic) allow entry is not pruned by a baseline sync...
        m.put_net(NetSet::Allow, net("198.51.100.0/24"), None, FLAG_DYNAMIC, 9)
            .unwrap();
        let rep = sync_baseline_allow(&mut m, &[net("10.0.0.0/8")]).unwrap();
        assert_eq!(rep.removed, 1, "stale static 203.0.113.7/32 handed over");
        let v = m.list_nets(NetSet::Allow).unwrap();
        let v = v
            .iter()
            .find(|(n, _)| *n == net("203.0.113.7/32"))
            .unwrap()
            .1;
        assert!(v.is_dynamic() && v.owner() == 0);
        assert_eq!(v.expires_ns, m.now_ns() + HANDOVER.as_nanos() as u64);
        // Nobody took it over: it lapses, and its slot is freed.
        src.advance_secs(HANDOVER.as_secs());
        let rep = sync_baseline_allow(&mut m, &[net("10.0.0.0/8")]).unwrap();
        assert_eq!(rep.removed, 0);
        let left: Vec<_> = m
            .list_nets(NetSet::Allow)
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(left.len(), 2);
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

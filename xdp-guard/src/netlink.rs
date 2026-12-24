//! Which XDP program an interface runs, asked from the kernel (`RTM_GETLINK`).
//!
//! What the loader once attached can be gone: the interface was deleted and
//! created again, or someone detached the program. Health has to reflect that.

use std::io;

const NLMSG_ERROR: u16 = 2;
const RTM_NEWLINK: u16 = 16;
const IFLA_XDP: u16 = 43;
/// Program ids by mode, inside `IFLA_XDP`.
const MODES: [(u16, &str); 3] = [(5, "native"), (6, "generic"), (7, "offload")];

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The value of attribute `kind` in a netlink attribute list.
fn attr(mut list: &[u8], kind: u16) -> Option<&[u8]> {
    loop {
        let len = usize::from(u16_at(list, 0)?);
        let value = list.get(4..len)?;
        // The two top bits are flags (nested, byte order).
        if u16_at(list, 2)? & 0x3fff == kind {
            return Some(value);
        }
        list = list.get(len.next_multiple_of(4)..)?;
    }
}

/// The mode in which the interface of an `RTM_GETLINK` answer runs program
/// `prog_id`, or `None` if it does not run it.
fn mode_in(answer: &[u8], prog_id: u32) -> io::Result<Option<&'static str>> {
    let short = || io::Error::from(io::ErrorKind::UnexpectedEof);
    match u16_at(answer, 4).ok_or_else(short)? {
        RTM_NEWLINK => {}
        NLMSG_ERROR => {
            let errno = u32_at(answer, 16).ok_or_else(short)? as i32;
            return Err(io::Error::from_raw_os_error(-errno));
        }
        other => return Err(io::Error::other(format!("netlink message type {other}"))),
    }
    // struct nlmsghdr and struct ifinfomsg, 16 bytes each.
    let xdp = attr(answer.get(32..).ok_or_else(short)?, IFLA_XDP);
    Ok(xdp.and_then(|xdp| {
        MODES
            .iter()
            .find(|(kind, _)| attr(xdp, *kind).and_then(|v| u32_at(v, 0)) == Some(prog_id))
            .map(|(_, mode)| *mode)
    }))
}

/// The index of an interface, or `None` if there is none of that name.
#[cfg(target_os = "linux")]
pub fn ifindex(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: a valid NUL-terminated string.
    Some(unsafe { libc::if_nametoindex(name.as_ptr()) }).filter(|i| *i != 0)
}

/// The mode in which interface `name` runs program `prog_id`, or `None` if it
/// does not run it. An error if there is no such interface.
#[cfg(target_os = "linux")]
pub fn attached_mode(name: &str, prog_id: u32) -> io::Result<Option<&'static str>> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let index = ifindex(name).ok_or(io::ErrorKind::NotFound)?;
    // SAFETY: plain syscall; the fd is checked before it is owned.
    let sock = unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd)
    };
    let mut req = [0u8; 32];
    req[0..4].copy_from_slice(&32u32.to_ne_bytes());
    req[4..6].copy_from_slice(&libc::RTM_GETLINK.to_ne_bytes());
    req[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    req[20..24].copy_from_slice(&index.to_ne_bytes()); // ifi_index
    let mut answer = vec![0u8; 64 * 1024];
    // SAFETY: both buffers are live and their lengths are passed along. The
    // kernel answers a request for one interface before `send` returns.
    let n = unsafe {
        if libc::send(sock.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        libc::recv(
            sock.as_raw_fd(),
            answer.as_mut_ptr().cast(),
            answer.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    mode_in(&answer[..n as usize], prog_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nla(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut b = ((value.len() + 4) as u16).to_ne_bytes().to_vec();
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(value);
        b.resize(b.len().next_multiple_of(4), 0);
        b
    }

    fn answer(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 16];
        b[4..6].copy_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(payload);
        b
    }

    fn link(attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p.extend(attrs.concat());
        answer(RTM_NEWLINK, &p)
    }

    #[test]
    fn finds_our_program_and_its_mode() {
        let name = nla(3, b"eth0\0");
        let xdp = |kind: u16, id: u32| {
            let inner = [
                nla(2, &[2]),
                nla(4, &id.to_ne_bytes()),
                nla(kind, &id.to_ne_bytes()),
            ];
            nla(IFLA_XDP | 0x8000, &inner.concat())
        };
        for (kind, mode) in MODES {
            let msg = link(&[name.clone(), xdp(kind, 77)]);
            assert_eq!(mode_in(&msg, 77).unwrap(), Some(mode));
            assert_eq!(mode_in(&msg, 78).unwrap(), None, "another program");
        }
        // Nothing attached, or no XDP attribute at all.
        let none = link(&[name.clone(), nla(IFLA_XDP | 0x8000, &nla(2, &[0]))]);
        assert_eq!(mode_in(&none, 77).unwrap(), None);
        assert_eq!(mode_in(&link(&[name]), 77).unwrap(), None);
    }

    #[test]
    fn errors_and_garbage_are_reported() {
        let gone = answer(NLMSG_ERROR, &(-19i32).to_ne_bytes());
        assert_eq!(mode_in(&gone, 1).unwrap_err().raw_os_error(), Some(19));
        assert!(mode_in(&[], 1).is_err());
        assert!(mode_in(&answer(99, &[0; 16]), 1).is_err());
        // An attribute that claims no length, or more than there is.
        for len in [0u16, 3, 200] {
            let mut bad = nla(3, b"eth0\0");
            bad[0..2].copy_from_slice(&len.to_ne_bytes());
            assert_eq!(mode_in(&link(&[bad]), 1).unwrap(), None);
        }
    }
}

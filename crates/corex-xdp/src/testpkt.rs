//! Crafted Ethernet frames for `BPF_PROG_TEST_RUN`. Checksums are left zero:
//! the XDP program never validates them.

pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_RST: u8 = 0x04;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4 {
    Tcp { flags: u8, window: u16 },
    Udp,
}

#[derive(Debug, Clone)]
pub struct Frame<'a> {
    /// 802.1Q / 802.1ad tags, outermost first (`true` = 802.1ad outer tag).
    pub vlans: Vec<(bool, u16)>,
    /// IPv6 extension headers as (type, bytes); the next-header byte is filled
    /// in on build.
    pub ext: Vec<(u8, Vec<u8>)>,
    pub src: std::net::IpAddr,
    pub dst: std::net::IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub l4: L4,
    /// Raw TCP options (zero-padded to a multiple of 4 on build).
    pub tcp_options: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn tcp(src: &str, dport: u16, flags: u8, window: u16, options: &'a [u8]) -> Self {
        Self {
            vlans: vec![],
            ext: vec![],
            src: src.parse().expect("src ip"),
            dst: if src.contains(':') {
                "2001:db8::80".parse().unwrap()
            } else {
                "192.0.2.80".parse().unwrap()
            },
            sport: 40000,
            dport,
            l4: L4::Tcp { flags, window },
            tcp_options: options,
            payload: &[],
        }
    }

    pub fn syn(src: &str, dport: u16, window: u16, options: &'a [u8]) -> Self {
        Self::tcp(src, dport, TCP_SYN, window, options)
    }

    pub fn udp(src: &str, dport: u16) -> Self {
        let mut f = Self::tcp(src, dport, 0, 0, &[]);
        f.l4 = L4::Udp;
        f
    }

    pub fn with_vlan(mut self, vid: u16) -> Self {
        self.vlans.push((false, vid));
        self
    }

    pub fn with_qinq(mut self, outer: u16, inner: u16) -> Self {
        self.vlans.push((true, outer));
        self.vlans.push((false, inner));
        self
    }

    pub fn with_ext(mut self, kind: u8, bytes: &[u8]) -> Self {
        self.ext.push((kind, bytes.to_vec()));
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut l4 = Vec::new();
        let proto = match self.l4 {
            L4::Tcp { flags, window } => {
                let mut opts = self.tcp_options.to_vec();
                while !opts.len().is_multiple_of(4) {
                    opts.push(0);
                }
                let doff = ((20 + opts.len()) / 4) as u8;
                l4.extend_from_slice(&self.sport.to_be_bytes());
                l4.extend_from_slice(&self.dport.to_be_bytes());
                l4.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]); // seq, ack
                l4.push(doff << 4);
                l4.push(flags);
                l4.extend_from_slice(&window.to_be_bytes());
                l4.extend_from_slice(&[0, 0, 0, 0]); // csum, urg
                l4.extend_from_slice(&opts);
                6u8
            }
            L4::Udp => {
                l4.extend_from_slice(&self.sport.to_be_bytes());
                l4.extend_from_slice(&self.dport.to_be_bytes());
                l4.extend_from_slice(&((8 + self.payload.len()) as u16).to_be_bytes());
                l4.extend_from_slice(&[0, 0]);
                17u8
            }
        };
        l4.extend_from_slice(self.payload);

        let mut out = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01];
        // Tag chain: each tag is TPID + TCI, the first TPID sitting where
        // the ethertype would be; the real ethertype follows the last tag.
        for (outer, vid) in &self.vlans {
            let tpid = if *outer { ETH_P_8021AD } else { ETH_P_8021Q };
            out.extend_from_slice(&tpid.to_be_bytes());
            out.extend_from_slice(&vid.to_be_bytes());
        }
        match (self.src, self.dst) {
            (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) => {
                out.extend_from_slice(&ETH_P_IP.to_be_bytes());
                let total = (20 + l4.len()) as u16;
                out.extend_from_slice(&[0x45, 0]);
                out.extend_from_slice(&total.to_be_bytes());
                out.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&d.octets());
            }
            (std::net::IpAddr::V6(s), std::net::IpAddr::V6(d)) => {
                out.extend_from_slice(&ETH_P_IPV6.to_be_bytes());
                out.extend_from_slice(&[0x60, 0, 0, 0]);
                let mut next = proto;
                for (kind, bytes) in self.ext.iter().rev() {
                    let mut h = bytes.clone();
                    h[0] = next;
                    l4.splice(0..0, h);
                    next = *kind;
                }
                out.extend_from_slice(&(l4.len() as u16).to_be_bytes());
                out.extend_from_slice(&[next, 64]);
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&d.octets());
            }
            _ => panic!("src and dst must be the same IP family"),
        }
        out.extend_from_slice(&l4);
        // BPF_PROG_TEST_RUN requires at least an Ethernet header's worth.
        while out.len() < 60 {
            out.push(0);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_syn_layout() {
        let f = Frame::syn("203.0.113.5", 443, 64240, &[2, 4, 5, 0xb4]).build();
        assert_eq!(&f[12..14], &ETH_P_IP.to_be_bytes());
        assert_eq!(f[14], 0x45);
        assert_eq!(f[23], 6, "tcp");
        assert_eq!(&f[26..30], &[203, 0, 113, 5]);
        let tcp = &f[34..];
        assert_eq!(&tcp[2..4], &443u16.to_be_bytes());
        assert_eq!(tcp[12] >> 4, 6, "20 + 4 option bytes");
        assert_eq!(tcp[13], TCP_SYN);
        assert_eq!(&tcp[14..16], &64240u16.to_be_bytes());
        assert_eq!(&tcp[20..24], &[2, 4, 5, 0xb4]);
    }

    #[test]
    fn vlan_and_qinq_chains() {
        let f = Frame::syn("203.0.113.5", 443, 1, &[])
            .with_vlan(100)
            .build();
        assert_eq!(&f[12..14], &ETH_P_8021Q.to_be_bytes());
        assert_eq!(&f[14..16], &100u16.to_be_bytes());
        assert_eq!(&f[16..18], &ETH_P_IP.to_be_bytes());
        let q = Frame::syn("203.0.113.5", 443, 1, &[])
            .with_qinq(10, 20)
            .build();
        assert_eq!(&q[12..14], &ETH_P_8021AD.to_be_bytes());
        assert_eq!(&q[16..18], &ETH_P_8021Q.to_be_bytes());
        assert_eq!(&q[20..22], &ETH_P_IP.to_be_bytes());
    }

    #[test]
    fn ipv6_and_udp() {
        let f = Frame::syn("2001:db8::bad", 443, 1, &[]).build();
        assert_eq!(&f[12..14], &ETH_P_IPV6.to_be_bytes());
        assert_eq!(f[20], 6);
        let u = Frame::udp("203.0.113.5", 443).build();
        assert_eq!(u[23], 17);
    }
}

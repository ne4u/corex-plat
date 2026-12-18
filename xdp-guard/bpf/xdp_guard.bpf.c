// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
/*
 * xdp_guard: drop banned sources and bad TCP SYN fingerprints before they
 * reach the host network stack (and Angie).
 *
 * Decision order for TCP/UDP packets to a guarded port:
 *   allow (LPM, checked first) -> ban (exact IP) -> cidr deny (LPM) ->
 *   JA4T on SYN-without-ACK.
 * Everything else (ARP, ICMP, VRRP, SSH, fragments, IPv6 extension headers,
 * unguarded ports, malformed frames) is passed untouched. Entries carry an
 * absolute CLOCK_BOOTTIME expiry that is enforced here, so a crashed or
 * stalled userspace can never leave a permanent ban behind.
 *
 * Map contents are owned by the policy agent (see corex-xdp); this file only
 * reads them. Maps are pinned by name under the loader's pin path.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "xdp_guard.h"

#define barrier_var(var) asm volatile("" : "+r"(var))

#define XG_NEVER_GUARD_PORT 22 /* SSH is never touched, whatever the config says */

struct xg_vlan_hdr {
	__be16 tci;
	__be16 encap_proto;
};

#define XG_HASH_MAP(NAME, KEY, MAX)                                  \
	struct {                                                      \
		__uint(type, BPF_MAP_TYPE_HASH);                      \
		__uint(max_entries, MAX);                             \
		__type(key, KEY);                                     \
		__type(value, struct xg_val);                         \
		__uint(pinning, LIBBPF_PIN_BY_NAME);                  \
	} NAME SEC(".maps")

#define XG_LPM_MAP(NAME, KEY, MAX)                                   \
	struct {                                                      \
		__uint(type, BPF_MAP_TYPE_LPM_TRIE);                  \
		__uint(max_entries, MAX);                             \
		__uint(map_flags, BPF_F_NO_PREALLOC);                 \
		__type(key, KEY);                                     \
		__type(value, struct xg_val);                         \
		__uint(pinning, LIBBPF_PIN_BY_NAME);                  \
	} NAME SEC(".maps")

XG_HASH_MAP(ban_v4, struct xg_addr4, 131072);
XG_HASH_MAP(ban_v6, struct xg_addr6, 131072);
XG_HASH_MAP(ja4t_ban, struct xg_ja4t_key, 8192);
XG_LPM_MAP(cidr_v4, struct xg_lpm4, 65536);
XG_LPM_MAP(cidr_v6, struct xg_lpm6, 16384);
XG_LPM_MAP(allow_v4, struct xg_lpm4, 4096);
XG_LPM_MAP(allow_v6, struct xg_lpm6, 1024);

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} guard_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xg_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, XG_STAT_MAX);
	__type(key, __u32);
	__type(value, struct xg_stat);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} drops SEC(".maps");

enum xg_act {
	XG_ACT_NONE = 0, /* no entry / mode off */
	XG_ACT_EXPIRED,
	XG_ACT_MONITOR,
	XG_ACT_DROP,
};

static __always_inline void stat_add(__u32 idx, __u64 bytes)
{
	struct xg_stat *s = bpf_map_lookup_elem(&stats, &idx);

	if (s) {
		s->packets += 1;
		s->bytes += bytes;
	}
}

static __always_inline enum xg_act entry_act(const struct xg_val *v, __u64 now, __u32 mode)
{
	if (v->expires_ns && now >= v->expires_ns)
		return XG_ACT_EXPIRED;
	if (mode == XG_MODE_OFF)
		return XG_ACT_NONE;
	if (mode == XG_MODE_MONITOR || (v->flags & XG_FLAG_MONITOR))
		return XG_ACT_MONITOR;
	return XG_ACT_DROP;
}

static __always_inline void sample_drop(const struct xg_config *cfg, const __u8 *src, __u8 family,
					__u8 reason, __u8 proto, __u16 dport)
{
	struct xg_drop_event *ev;

	if (!cfg->sample_rate || bpf_get_prandom_u32() % cfg->sample_rate)
		return;
	ev = bpf_ringbuf_reserve(&drops, sizeof(*ev), 0);
	if (!ev)
		return;
	__builtin_memset(ev, 0, sizeof(*ev));
	if (family == 4)
		__builtin_memcpy(ev->src, src, 4);
	else
		__builtin_memcpy(ev->src, src, 16);
	ev->family = family;
	ev->reason = reason;
	ev->proto = proto;
	ev->dport = dport;
	bpf_ringbuf_submit(ev, 0);
}

/* Record the outcome of a matched entry and return the XDP verdict, or -1 to
 * keep evaluating (expired / mode off / monitor). Monitor matches count the
 * hit and continue so a later enforced class (e.g. JA4T enforce under IP/CIDR
 * monitor) still drops the packet. */
static __always_inline int apply(enum xg_act act, __u32 drop_idx, __u32 mon_idx, __u64 bytes,
				 const struct xg_config *cfg, const __u8 *src, __u8 family, __u8 proto,
				 __u16 dport)
{
	switch (act) {
	case XG_ACT_EXPIRED:
		stat_add(XG_STAT_EXPIRED, bytes);
		return -1;
	case XG_ACT_MONITOR:
		stat_add(mon_idx, bytes);
		return -1;
	case XG_ACT_DROP:
		stat_add(drop_idx, bytes);
		sample_drop(cfg, src, family, drop_idx, proto, dport);
		return XDP_DROP;
	default:
		return -1;
	}
}

/* Fill `key` from the SYN's options exactly like corex_xdp::ja4t::parse_syn_options.
 * Returns 0 on success, -1 if the header is malformed.
 *
 * The cursor is a packet pointer that is bounds-checked against data_end
 * immediately before every dereference (the verifier loses the proof when the
 * offset is carried in a scalar), and also against the end of the TCP header
 * so padding and payload bytes are never parsed as options. */
static __always_inline int parse_ja4t(struct tcphdr *tcp, void *end, struct xg_ja4t_key *key)
{
	__u32 hdr = tcp->doff * 4;
	__u8 *cur = (__u8 *)(tcp + 1);
	__u8 *oend;
	__u32 n = 0;

	__builtin_memset(key, 0, sizeof(*key));
	key->window = bpf_ntohs(tcp->window);
	if (hdr < sizeof(*tcp) || hdr > sizeof(*tcp) + 40)
		return -1;
	oend = (__u8 *)tcp + hdr;
	if ((void *)oend > end)
		return -1;
	/* Hide the oend <= end relation from the optimiser: otherwise it folds
	 * every `cur + N > end` check into the `oend` comparison, and the
	 * verifier (which does not relate the two) rejects the dereferences. */
	barrier_var(oend);

#pragma unroll
	for (int i = 0; i < 40; i++) {
		__u8 kind, len;

		if ((void *)(cur + 1) > (void *)oend || (void *)(cur + 1) > end)
			break;
		kind = *cur;
		if (kind == 0) { /* EOL is a recorded kind; padding after it is ignored */
			if (n < XG_JA4T_MAX_OPTS)
				key->opts[n++] = 0;
			break;
		}
		if (kind == 1) { /* NOP */
			if (n < XG_JA4T_MAX_OPTS)
				key->opts[n++] = 1;
			cur += 1;
			continue;
		}
		if ((void *)(cur + 2) > (void *)oend || (void *)(cur + 2) > end)
			break;
		len = cur[1];
		if (len < 2 || (void *)(cur + len) > (void *)oend || (void *)(cur + len) > end)
			break;
		/* Same trick for `len`: keep the constant-offset checks below. */
		barrier_var(len);
		if (n < XG_JA4T_MAX_OPTS)
			key->opts[n++] = kind;
		if (kind == 2 && len == 4) {
			if ((void *)(cur + 4) > end)
				break;
			key->mss = ((__u16)cur[2] << 8) | cur[3];
		} else if (kind == 3 && len == 3) {
			if ((void *)(cur + 3) > end)
				break;
			key->wscale = cur[2];
		}
		cur += len;
	}
	key->nopts = n;
	return 0;
}

SEC("xdp")
int xdp_guard(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	__u64 bytes = end - data;
	struct xg_config *cfg;
	struct ethhdr *eth = data;
	void *nh, *l4;
	__u16 h_proto, port, dport_be;
	__u8 proto, family;
	__u32 zero = 0;
	__u64 now;
	int verdict;
	struct xg_val *v;
	struct tcphdr *tcp = NULL;

	/* Source address, in whichever family the packet uses. */
	struct xg_addr4 s4 = {};
	struct xg_addr6 s6 = {};

	cfg = bpf_map_lookup_elem(&config, &zero);
	if (!cfg || !cfg->enabled)
		return XDP_PASS;

	if ((void *)(eth + 1) > end)
		return XDP_PASS;
	h_proto = eth->h_proto;
	nh = eth + 1;

#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
			struct xg_vlan_hdr *vh = nh;

			if ((void *)(vh + 1) > end) {
				stat_add(XG_STAT_PARSE_ERR, bytes);
				return XDP_PASS;
			}
			h_proto = vh->encap_proto;
			nh = vh + 1;
		}
	}

	if (h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = nh;
		__u32 ihl;

		if ((void *)(ip + 1) > end) {
			stat_add(XG_STAT_PARSE_ERR, bytes);
			return XDP_PASS;
		}
		ihl = ip->ihl * 4;
		if (ihl < sizeof(*ip))
			return XDP_PASS;
		l4 = (void *)ip + ihl;
		if (l4 > end)
			return XDP_PASS;
		if (ip->frag_off & bpf_htons(0x1fff)) /* non-first fragment: no L4 header */
			return XDP_PASS;
		proto = ip->protocol;
		family = 4;
		__builtin_memcpy(s4.a, &ip->saddr, 4);
	} else if (h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = nh;

		if ((void *)(ip6 + 1) > end) {
			stat_add(XG_STAT_PARSE_ERR, bytes);
			return XDP_PASS;
		}
		l4 = ip6 + 1;
		proto = ip6->nexthdr; /* extension headers are not chased: passed */
		family = 6;
		__builtin_memcpy(s6.a, &ip6->saddr, 16);
	} else {
		return XDP_PASS;
	}

	if (proto == IPPROTO_TCP) {
		tcp = l4;
		if ((void *)(tcp + 1) > end) {
			stat_add(XG_STAT_PARSE_ERR, bytes);
			return XDP_PASS;
		}
		dport_be = tcp->dest;
	} else if (proto == IPPROTO_UDP) {
		struct udphdr *udp = l4;

		if ((void *)(udp + 1) > end) {
			stat_add(XG_STAT_PARSE_ERR, bytes);
			return XDP_PASS;
		}
		dport_be = udp->dest;
	} else {
		return XDP_PASS;
	}

	port = bpf_ntohs(dport_be);
	if (port == XG_NEVER_GUARD_PORT || !bpf_map_lookup_elem(&guard_ports, &port)) {
		stat_add(XG_STAT_UNGUARDED, bytes);
		return XDP_PASS;
	}
	stat_add(family == 4 ? XG_STAT_V4 : XG_STAT_V6, bytes);

	now = bpf_ktime_get_boot_ns();

	/* 1. allowlist wins over everything below */
	if (family == 4) {
		struct xg_lpm4 k = { .prefixlen = 32 };

		__builtin_memcpy(k.addr, s4.a, 4);
		v = bpf_map_lookup_elem(&allow_v4, &k);
	} else {
		struct xg_lpm6 k = { .prefixlen = 128 };

		__builtin_memcpy(k.addr, s6.a, 16);
		v = bpf_map_lookup_elem(&allow_v6, &k);
	}
	if (v && !(v->expires_ns && now >= v->expires_ns)) {
		stat_add(XG_STAT_ALLOW, bytes);
		return XDP_PASS;
	}

	/* 2. exact-IP bans */
	v = family == 4 ? bpf_map_lookup_elem(&ban_v4, &s4) : bpf_map_lookup_elem(&ban_v6, &s6);
	if (v) {
		verdict = apply(entry_act(v, now, cfg->ip_mode), XG_STAT_DROP_BAN, XG_STAT_MON_BAN, bytes, cfg,
				family == 4 ? s4.a : s6.a, family, proto, port);
		if (verdict >= 0)
			return verdict;
	}

	/* 3. CIDR deny (static lists, feeds) */
	if (family == 4) {
		struct xg_lpm4 k = { .prefixlen = 32 };

		__builtin_memcpy(k.addr, s4.a, 4);
		v = bpf_map_lookup_elem(&cidr_v4, &k);
	} else {
		struct xg_lpm6 k = { .prefixlen = 128 };

		__builtin_memcpy(k.addr, s6.a, 16);
		v = bpf_map_lookup_elem(&cidr_v6, &k);
	}
	if (v) {
		verdict = apply(entry_act(v, now, cfg->cidr_mode), XG_STAT_DROP_CIDR, XG_STAT_MON_CIDR, bytes, cfg,
				family == 4 ? s4.a : s6.a, family, proto, port);
		if (verdict >= 0)
			return verdict;
	}

	/* 4. JA4T: only on the first packet of a connection (SYN, no ACK/RST) */
	if (tcp && cfg->ja4t_mode != XG_MODE_OFF && tcp->syn && !tcp->ack && !tcp->rst) {
		struct xg_ja4t_key key;

		if (parse_ja4t(tcp, end, &key) == 0) {
			v = bpf_map_lookup_elem(&ja4t_ban, &key);
			if (v) {
				verdict = apply(entry_act(v, now, cfg->ja4t_mode), XG_STAT_DROP_JA4T,
						XG_STAT_MON_JA4T, bytes, cfg, family == 4 ? s4.a : s6.a, family,
						proto, port);
				if (verdict >= 0)
					return verdict;
			}
		}
	}

	stat_add(XG_STAT_PASS, bytes);
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";

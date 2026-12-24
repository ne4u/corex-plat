/* SPDX-License-Identifier: GPL-2.0 OR Apache-2.0 */
/*
 * Layouts shared between the kernel program and userspace.
 *
 * Mirrored by hand in crates/corex-xdp/src/types.rs (the LAYOUT_* constants);
 * the _Static_asserts below and the unit tests there fail if they drift.
 * Integers are host-endian; IP address bytes are in network order.
 */
#ifndef XDP_GUARD_H
#define XDP_GUARD_H

#include <linux/types.h>

#define XG_JA4T_MAX_OPTS 16

/* xg_val.flags */
#define XG_FLAG_MONITOR (1u << 0) /* count would-drop, pass the packet */
#define XG_FLAG_DYNAMIC (1u << 1) /* written by the policy agent */
/* Bits 16-31 name the agent instance that wrote the entry. Not read here. */

/* xg_config modes (per match class) */
#define XG_MODE_OFF     0
#define XG_MODE_MONITOR 1
#define XG_MODE_ENFORCE 2

/* Value of every ban / cidr / allow / ja4t entry. expires_ns is an absolute
 * CLOCK_BOOTTIME timestamp checked in kernel; 0 means "no expiry". */
struct xg_val {
	__u64 expires_ns;
	__u32 flags;
	__u32 reason;
};

struct xg_addr4 {
	__u8 a[4];
};

struct xg_addr6 {
	__u8 a[16];
};

struct xg_lpm4 {
	__u32 prefixlen;
	__u8 addr[4];
};

struct xg_lpm6 {
	__u32 prefixlen;
	__u8 addr[16];
};

/* JA4T key: window_options_mss_wscale of the TCP SYN. Unused option slots and
 * the pad are zero so the whole struct can be hashed. */
struct xg_ja4t_key {
	__u16 window;
	__u16 mss;
	__u8 wscale;
	__u8 nopts;
	__u8 opts[XG_JA4T_MAX_OPTS];
	__u8 pad[2];
};

struct xg_config {
	__u32 enabled;
	__u32 ip_mode;
	__u32 cidr_mode;
	__u32 ja4t_mode;
	__u32 sample_rate; /* 1-in-N drops into the ring buffer, 0 = off */
	__u32 initialized;
	__u32 pad[2];
};

enum xg_stat_idx {
	XG_STAT_PASS = 0,
	XG_STAT_ALLOW,
	XG_STAT_DROP_BAN,
	XG_STAT_MON_BAN,
	XG_STAT_DROP_CIDR,
	XG_STAT_MON_CIDR,
	XG_STAT_DROP_JA4T,
	XG_STAT_MON_JA4T,
	XG_STAT_EXPIRED,
	XG_STAT_UNGUARDED,
	XG_STAT_PARSE_ERR,
	XG_STAT_V4,
	XG_STAT_V6,
	XG_STAT_MAX,
};

struct xg_stat {
	__u64 packets;
	__u64 bytes;
};

/* Sampled drop event pushed to the ring buffer. */
struct xg_drop_event {
	__u8 src[16];
	__u8 family; /* 4 or 6 */
	__u8 reason; /* enum xg_stat_idx of the drop counter */
	__u8 proto;
	__u8 pad;
	__u16 dport;
	__u16 pad2;
};

_Static_assert(sizeof(struct xg_val) == 16, "xg_val layout");
_Static_assert(sizeof(struct xg_lpm4) == 8, "xg_lpm4 layout");
_Static_assert(sizeof(struct xg_lpm6) == 20, "xg_lpm6 layout");
_Static_assert(sizeof(struct xg_ja4t_key) == 24, "xg_ja4t_key layout");
_Static_assert(sizeof(struct xg_config) == 32, "xg_config layout");
_Static_assert(sizeof(struct xg_stat) == 16, "xg_stat layout");
_Static_assert(sizeof(struct xg_drop_event) == 24, "xg_drop_event layout");
_Static_assert(XG_STAT_MAX == 13, "stat count mirrored in corex-xdp");

#endif /* XDP_GUARD_H */

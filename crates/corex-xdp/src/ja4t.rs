//! JA4T (TCP SYN fingerprint) encoding.
//!
//! String form (`$xngin_ja4t`, FoxIO JA4T): `window_options_mss_wscale`, for
//! example `64240_2-4-8-1-3_1460_7`. Options are the TCP option *kinds* in
//! wire order joined with `-`; an absent MSS or window-scale is `0`.
//!
//! The kernel program derives the same key from the raw SYN
//! (`xg_parse_ja4t` in `xdp_guard.bpf.c`); `parse_syn_options` here is the
//! reference implementation both are tested against with
//! `shared/ja4t-golden.json`.

use crate::types::{Ja4tKey, JA4T_MAX_OPTS};

const OPT_EOL: u8 = 0;
const OPT_NOP: u8 = 1;
const OPT_MSS: u8 = 2;
const OPT_WSCALE: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ja4tError {
    Format,
    Number,
}

impl std::fmt::Display for Ja4tError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format => f.write_str("ja4t must look like window_options_mss_wscale"),
            Self::Number => f.write_str("ja4t field out of range"),
        }
    }
}

impl std::error::Error for Ja4tError {}

fn finish(window: u16, kinds: &[u8], mss: u16, wscale: u8) -> Ja4tKey {
    let mut opts = [0u8; JA4T_MAX_OPTS];
    let n = kinds.len().min(JA4T_MAX_OPTS);
    opts[..n].copy_from_slice(&kinds[..n]);
    Ja4tKey {
        window,
        mss,
        wscale,
        nopts: n as u8,
        opts,
    }
}

/// Parse the option bytes of a SYN (the TCP header after the fixed 20 bytes)
/// exactly like the kernel program: stop at EOL or a malformed length, record
/// every option kind (NOPs and the EOL included) up to [`JA4T_MAX_OPTS`], and capture the
/// MSS and window-scale values.
pub fn parse_syn_options(window: u16, opts: &[u8]) -> Ja4tKey {
    let mut kinds = Vec::new();
    let (mut mss, mut wscale) = (0u16, 0u8);
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        if kind == OPT_EOL {
            // EOL is itself an option kind in the fingerprint; padding after
            // it is ignored.
            if kinds.len() < JA4T_MAX_OPTS {
                kinds.push(kind);
            }
            break;
        }
        if kind == OPT_NOP {
            if kinds.len() < JA4T_MAX_OPTS {
                kinds.push(kind);
            }
            i += 1;
            continue;
        }
        let Some(&len) = opts.get(i + 1) else { break };
        let len = len as usize;
        if len < 2 || i + len > opts.len() {
            break;
        }
        if kinds.len() < JA4T_MAX_OPTS {
            kinds.push(kind);
        }
        if kind == OPT_MSS && len == 4 {
            mss = u16::from_be_bytes([opts[i + 2], opts[i + 3]]);
        } else if kind == OPT_WSCALE && len == 3 {
            wscale = opts[i + 2];
        }
        i += len;
    }
    finish(window, &kinds, mss, wscale)
}

/// Parse a `$xngin_ja4t` string into the kernel key.
pub fn parse(s: &str) -> Result<Ja4tKey, Ja4tError> {
    let parts: Vec<&str> = s.trim().split('_').collect();
    if parts.len() != 4 {
        return Err(Ja4tError::Format);
    }
    let window: u16 = parts[0].parse().map_err(|_| Ja4tError::Number)?;
    let mss: u16 = if parts[2].is_empty() {
        0
    } else {
        parts[2].parse().map_err(|_| Ja4tError::Number)?
    };
    let wscale: u8 = if parts[3].is_empty() {
        0
    } else {
        parts[3].parse().map_err(|_| Ja4tError::Number)?
    };
    let mut kinds = Vec::new();
    if !parts[1].is_empty() {
        for k in parts[1].split('-') {
            kinds.push(k.parse::<u8>().map_err(|_| Ja4tError::Number)?);
        }
    }
    Ok(finish(window, &kinds, mss, wscale))
}

/// Canonical string for a key (inverse of [`parse`]).
pub fn to_string(key: &Ja4tKey) -> String {
    let opts: Vec<String> = key.opts[..key.nopts as usize]
        .iter()
        .map(u8::to_string)
        .collect();
    format!(
        "{}_{}_{}_{}",
        key.window,
        opts.join("-"),
        key.mss,
        key.wscale
    )
}

/// Normalise a string so equal fingerprints compare equal as text.
pub fn canonical(s: &str) -> Result<String, Ja4tError> {
    parse(s).map(|k| to_string(&k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Golden {
        name: String,
        ja4t: String,
        window: u16,
        options_hex: String,
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    pub(crate) fn golden() -> Vec<(String, String, u16, Vec<u8>)> {
        let text = include_str!("../../../shared/ja4t-golden.json");
        let v: Vec<Golden> = serde_json::from_str(text).unwrap();
        v.into_iter()
            .map(|g| (g.name, g.ja4t, g.window, unhex(&g.options_hex)))
            .collect()
    }

    #[test]
    fn golden_vectors_match_encoder_and_parser() {
        let vectors = golden();
        assert!(vectors.len() >= 6);
        for (name, ja4t, window, opts) in vectors {
            let from_syn = parse_syn_options(window, &opts);
            assert_eq!(to_string(&from_syn), ja4t, "{name}: SYN options -> string");
            assert_eq!(parse(&ja4t).unwrap(), from_syn, "{name}: string -> key");
        }
    }

    #[test]
    fn parse_rejects_malformed() {
        for bad in [
            "",
            "1_2_3",
            "a_2-4_1460_7",
            "65536_2_1_1",
            "1_2-x_1_1",
            "1_2_70000_1",
            "1_2_1_300",
            "1_300_1_1",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn absent_fields_are_zero() {
        let k = parse("1024__0_0").unwrap();
        assert_eq!((k.nopts, k.mss, k.wscale), (0, 0, 0));
        assert_eq!(to_string(&k), "1024__0_0");
        assert_eq!(parse("1024___").unwrap(), k, "empty mss/wscale mean absent");
    }

    #[test]
    fn option_list_is_truncated_to_the_key_capacity() {
        let long: Vec<String> = (0..20).map(|_| "1".to_string()).collect();
        let k = parse(&format!("100_{}_1460_0", long.join("-"))).unwrap();
        assert_eq!(k.nopts as usize, JA4T_MAX_OPTS);
        // Same truncation when derived from a SYN with 40 NOPs.
        let syn = parse_syn_options(100, &[1u8; 40]);
        assert_eq!(syn.nopts as usize, JA4T_MAX_OPTS);
    }

    #[test]
    fn malformed_options_stop_parsing() {
        // MSS option claiming 4 bytes but truncated: kinds so far survive.
        let k = parse_syn_options(1, &[1, 2, 4, 5]);
        assert_eq!(to_string(&k), "1_1_0_0");
        // Length < 2 is rejected.
        assert_eq!(to_string(&parse_syn_options(1, &[3, 1, 9])), "1__0_0");
        // EOL stops parsing.
        assert_eq!(to_string(&parse_syn_options(1, &[1, 0, 1, 1])), "1_1-0_0_0");
    }

    #[test]
    fn canonical_normalises() {
        assert_eq!(
            canonical(" 64240_2-4-8-1-3_1460_7 ").unwrap(),
            "64240_2-4-8-1-3_1460_7"
        );
    }
}

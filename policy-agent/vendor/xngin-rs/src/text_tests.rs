use std::collections::HashMap;

use crate::proto_tests::{len_entry, reserved_entry};
use crate::server::read_request;
use crate::text::TextBuf;
use crate::*;

/// A fixed sequence of numbers that look random (xorshift).
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }
}

#[test]
fn every_text_reads_the_same() {
    let mut buf = TextBuf::default();
    for s in ["host", "x-own", "", "caf\u{e9}", "host"] {
        buf.push(s.as_bytes());
        buf.push_name(s.as_bytes());
    }
    buf.push(b"bad \xff\xfe utf-8");
    let mut cutter = buf.cutter();
    for s in ["host", "x-own", "", "caf\u{e9}", "host"] {
        for t in [cutter.cut(), cutter.cut(), Text::from(s.to_string()), Text::from(s)] {
            assert_eq!((t.as_str(), t.clone().into_string()), (s, s.to_string()));
            let (owned, text) = (s.to_string(), Text::from(s));
            assert!(t == s && t == *s && t == owned && s == t && t == text);
            assert_eq!((format!("{t}"), format!("{t:?}")), (s.to_string(), format!("{s:?}")));
        }
    }
    assert_eq!(cutter.cut(), "bad \u{fffd}\u{fffd} utf-8");
}

/// Does what a `HashMap` does, for a few names and for many, in the order
/// of insertion.
#[test]
fn a_map_is_a_map() {
    for names in [1, 5, 47, 48, 49, 50, 400] {
        let mut dice = Dice(names as u64);
        let mut map: Map<Value> = Map::new();
        let mut model: HashMap<String, Value> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        for step in 0..names as u64 * 8 {
            let name = format!("n{}", dice.roll(names));
            let was = model.get(&name).cloned();
            assert_eq!((map.get(&name), map.contains_key(&name)), (was.as_ref(), was.is_some()));
            match dice.roll(8) {
                0 => {
                    assert_eq!((map.remove(&name), model.remove(&name)), (was.clone(), was));
                    order.retain(|n| *n != name);
                }
                _ => {
                    if was.is_none() {
                        order.push(name.clone());
                    }
                    assert_eq!(map.insert(name.clone().into(), Value::Uint(step)), was);
                    model.insert(name, Value::Uint(step));
                }
            }
            assert_eq!((map.len(), map.is_empty()), (model.len(), model.is_empty()));
        }
        assert!(map.keys().eq(order.iter()));
        assert!(map.iter().all(|(name, value)| model[name.as_str()] == *value));
        *map.get_mut(&order[0]).unwrap() = Value::Null;
        assert_eq!(map[&order[0]], Value::Null);
        map.clear();
        assert!(map.is_empty() && map.get(&order[0]).is_none());
        map.extend([("again", Value::Bool(true))]);
        assert_eq!(format!("{map:?}"), r#"{"again": Bool(true)}"#);
    }
}

#[test]
fn values_keep_their_order() {
    let mut map: Map<Values> = Map::new();
    for (n, v) in [("a", "1"), ("b", "2"), ("a", "3"), ("a", "4")] {
        map.entry(n.into()).or_default().push(v.into());
    }
    assert_eq!(format!("{map:?}"), r#"{"a": ["1", "3", "4"], "b": ["2"]}"#);
    assert_eq!((map["a"].first(), map["a"].last()), (Some(&"1".into()), Some(&"4".into())));
    assert!(matches!(map["b"], Values::One(_)));
    assert!(Values::default().is_empty());
}

/// A request read from the wire has what `parse_notify` finds there.
#[test]
fn a_request_is_what_the_payload_says() {
    fn value(dice: &mut Dice, depth: usize) -> Value {
        let text = |dice: &mut Dice| -> Text {
            let all = ["", "GET", "/a/b?c=d", "caf\u{e9}", "gzip", "a longer value, as a cookie has"];
            all[dice.roll(all.len())].into()
        };
        match dice.roll(if depth < 3 { 9 } else { 7 }) {
            0 => Value::Null,
            1 => Value::Bool(dice.roll(2) == 0),
            2 => Value::Int(-(dice.roll(1 << 20) as i64)),
            3 => Value::Uint(dice.roll(1 << 40) as u64),
            4 => Value::Ipv4([192, 0, 2, dice.roll(256) as u8].into()),
            5 => Value::Bin(vec![0xff; dice.roll(5)]),
            6 => Value::Str(text(dice)),
            7 => Value::StrList((0..dice.roll(4)).map(|_| text(dice)).collect()),
            _ => Value::Kvl((0..dice.roll(6)).map(|_| (name(dice), value(dice, depth + 1))).collect()),
        }
    }
    fn name(dice: &mut Dice) -> Text {
        let all = ["host", "uri", "headers", "vars", "body-truncated", "headers-truncated", "x-own", "",
                   "cookie", "h\u{f6}st", "src-ip"];
        all[dice.roll(all.len())].into()
    }
    let mut dice = Dice(7);
    let mut text = TextBuf::default();
    let mut refused = 0;
    for round in 0..20_000 {
        let mut payload = Vec::new();
        let msg = ["http-request", "http-response", "other"][round % 3];
        enc_varint(&mut payload, msg.len() as u64);
        payload.extend_from_slice(msg.as_bytes());
        for _ in 0..dice.roll(12) {
            let (name, value) = (name(&mut dice), value(&mut dice, 0));
            enc_kv(&mut payload, &name, &value);
            // entries of a reserved type, which are left out, around it and
            // around the entries of a list
            match dice.roll(8) {
                0 => payload.extend(reserved_entry(name.as_bytes())),
                1 => {
                    let mut list = reserved_entry(b"host");
                    enc_kv(&mut list, &name, &value);
                    list.extend(reserved_entry(b""));
                    payload.extend(len_entry(b"headers", 0x0b, &list));
                }
                _ => {}
            }
        }
        // some are broken: cut short, or with a byte changed
        if round % 4 == 0 {
            payload.truncate(dice.roll(payload.len() + 1));
        } else if round % 4 == 1 {
            let at = dice.roll(payload.len());
            payload[at] = dice.roll(256) as u8;
        }
        let read = read_request(&payload, FL_NOTIFY_ASYNC, &mut text);
        let Ok((msg, kvs)) = proto::parse_notify(&payload) else {
            assert!(read.is_err(), "{payload:?}");
            refused += 1;
            continue;
        };
        let read = read.expect("parse_notify takes it");
        let mut fields: HashMap<Text, Value> = HashMap::new();
        let mut headers: HashMap<Text, Vec<Text>> = HashMap::new();
        let mut truncated = [false; 2];
        for (name, value) in kvs {
            match (name.as_str(), value) {
                ("headers", Value::Kvl(pairs)) => {
                    for (name, value) in pairs {
                        if let Value::Str(value) = value {
                            headers.entry(name).or_default().push(value);
                        }
                    }
                }
                ("headers", _) => {}
                ("body-truncated", value) => truncated[0] = value == Value::Bool(true),
                ("headers-truncated", value) => truncated[1] = value == Value::Bool(true),
                (_, value) => drop(fields.insert(name, value)),
            }
        }
        assert_eq!((read.msg.as_str(), read.async_mode, read.full_body), (&*msg, true, false));
        assert_eq!([read.body_truncated, read.headers_truncated], truncated);
        assert_eq!((read.fields.len(), read.headers.len()), (fields.len(), headers.len()));
        assert!(read.fields.iter().all(|(name, value)| fields[name] == *value));
        assert!(read.headers.iter().all(|(name, values)| headers[name] == **values));
    }
    assert!((500..10_000).contains(&refused), "{refused}");
}

/// A verdict is written as its KVs would be.
#[test]
fn a_verdict_reads_back() {
    let pairs = |n: &str| vec![(format!("{n}-a"), "1".repeat(200)), (format!("{n}-b"), String::new())];
    let v = Verdict {
        action: "deny".into(),
        status: Some(-1),
        body: Some(vec![7; 300]),
        content_type: Some("text/html".into()),
        location: Some("/l".into()),
        set_headers: pairs("set"),
        unset_headers: vec!["u1".into(), "u2".into()],
        req_body: Some(vec![]),
        req_uri: Some("/u".into()),
        req_args: Some("".into()),
        res_set_headers: pairs("res"),
        res_unset_headers: vec!["r1".into()],
        res_body: Some(vec![9]),
        vars: vec![("v".into(), "w".to_string().into())],
        cache_ttl: Some(300),
        body_stream: true,
        reason: Some("why".into()),
        score: Some(i64::MIN),
    };
    let kvl = |pairs: Vec<(String, String)>| {
        Value::Kvl(pairs.into_iter().map(|(k, v)| (k.into(), Value::Str(v.into()))).collect())
    };
    let want: Vec<(Text, Value)> = vec![
        ("action".into(), Value::Str("deny".into())),
        ("status".into(), Value::Int(-1)),
        ("body".into(), Value::Bin(vec![7; 300])),
        ("content-type".into(), Value::Str("text/html".into())),
        ("location".into(), Value::Str("/l".into())),
        ("hdr-set".into(), kvl(pairs("set"))),
        ("hdr-unset".into(), Value::StrList(vec!["u1".into(), "u2".into()])),
        ("req-body".into(), Value::Bin(vec![])),
        ("req-uri".into(), Value::Str("/u".into())),
        ("req-args".into(), Value::Str("".into())),
        ("res-hdr-set".into(), kvl(pairs("res"))),
        ("res-hdr-unset".into(), Value::StrList(vec!["r1".into()])),
        ("res-body".into(), Value::Bin(vec![9])),
        ("vars".into(), Value::Kvl(vec![("v".into(), Value::Str("w".into()))])),
        ("cache-ttl".into(), Value::Uint(300)),
        ("body-stream".into(), Value::Uint(1)),
        ("reason".into(), Value::Str("why".into())),
        ("score".into(), Value::Int(i64::MIN)),
    ];
    let payload = v.marshal();
    assert_eq!(Reader::new(&payload).kv_list().unwrap(), want);
    // byte for byte as `enc_kv` writes them
    let mut encoded = Vec::new();
    want.iter().for_each(|(k, v)| enc_kv(&mut encoded, k, v));
    assert_eq!((payload.len(), &payload), (v.encoded_len(), &encoded));
}

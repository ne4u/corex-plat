//! The engine's request ids as map keys, and tables that forget them.
//!
//! nginx-xngin names a request `<connection>-<sequence>`. What joins a
//! response to its request is looked up for every request there is, so it is
//! kept by those two numbers rather than by the text.

use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use xngin_rs::Request;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rid(u64, u64);

impl Rid {
    /// The id of this request, or of the one that this is the response to.
    pub(crate) fn of(req: &Request) -> Option<Self> {
        Self::new(req.get("request-id")?)
    }

    #[cfg(test)]
    pub(crate) fn numbered(connection: u64, sequence: u64) -> Self {
        Self(connection, sequence)
    }

    /// `None` for a request without an id. An id that is not two numbers is
    /// hashed.
    pub(crate) fn new(id: &str) -> Option<Self> {
        // As the engine writes them; `01-2` is not the id `1-2`.
        let number = |s: &str| {
            let plain = !s.starts_with(['0', '+']);
            plain.then(|| s.parse::<u64>().ok()).flatten()
        };
        let numbers = id
            .split_once('-')
            .and_then(|(conn, seq)| Some(Self(number(conn)?, number(seq)?)));
        let half = |n: u8| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            (n, id).hash(&mut h);
            h.finish()
        };
        (!id.is_empty()).then(|| numbers.unwrap_or_else(|| Self(half(0), half(1))))
    }
}

impl Hash for Rid {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write_u64(self.0);
        h.write_u64(self.1);
    }
}

/// Enough for numbers no client can choose; much faster than the default.
#[derive(Default)]
pub(crate) struct Mix(u64);

impl Hasher for Mix {
    fn write_u64(&mut self, n: u64) {
        let x = u128::from(self.0 ^ n ^ 0x9E37_79B9_7F4A_7C15) * 0xA076_1D64_78BD_642F;
        self.0 = (x as u64) ^ (x >> 64) as u64;
    }

    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.write_u64(u64::from(*b));
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

pub(crate) type ByRid = BuildHasherDefault<Mix>;

const SHARDS: usize = 256;

/// Small facts about recent requests or clients, by id.
///
/// Kept in two generations: when the new one is full or old enough, it
/// becomes the old one, and the one before is emptied as a whole. So at any
/// request rate the table has a size limit, and no request waits while
/// millions of entries are searched for the expired ones.
pub(crate) struct Recent<K, V, S = ByRid> {
    shards: Vec<Shard<K, V, S>>,
    /// Entries of one shard's generation.
    cap: usize,
    hasher: S,
}

/// On its own cache lines, so that shards do not slow each other down.
#[repr(align(128))]
struct Shard<K, V, S>(Mutex<Generations<K, V, S>>);

struct Generations<K, V, S> {
    new: HashMap<K, V, S>,
    old: HashMap<K, V, S>,
    since: Instant,
}

impl<K, V, S> Generations<K, V, S> {
    /// Keeps the memory of the emptied one: requests wait for this, and as
    /// long as they are this many, it is needed again.
    fn turn(&mut self) {
        std::mem::swap(&mut self.new, &mut self.old);
        self.new.clear();
        self.since = Instant::now();
    }
}

/// `Copy`, so emptying a generation visits no entry.
impl<K, V, S> Recent<K, V, S>
where
    K: Copy + Eq + Hash,
    V: Copy,
    S: BuildHasher + Clone + Default,
{
    /// Remembers at least the last `cap` entries, twice as many at most.
    pub(crate) fn new(cap: usize) -> Self {
        let hasher = S::default();
        let shard = || {
            Shard(Mutex::new(Generations {
                new: HashMap::with_hasher(hasher.clone()),
                old: HashMap::with_hasher(hasher.clone()),
                since: Instant::now(),
            }))
        };
        Self {
            shards: (0..SHARDS).map(|_| shard()).collect(),
            cap: cap.div_ceil(SHARDS),
            hasher,
        }
    }

    fn shard(&self, id: K) -> MutexGuard<'_, Generations<K, V, S>> {
        // The maps use the lowest and the highest bits of the same hash.
        let n = (self.hasher.hash_one(id) >> 32) as usize % SHARDS;
        self.shards[n].0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn insert(&self, id: K, v: V) {
        let mut g = self.shard(id);
        if g.new.len() >= self.cap {
            g.turn();
        }
        g.new.insert(id, v);
    }

    /// The value of `id`, or `v` if there is none. Either way it is
    /// remembered as long as a new one.
    pub(crate) fn get_or_insert(&self, id: K, v: impl FnOnce() -> V) -> V {
        let mut g = self.shard(id);
        if let Some(v) = g.new.get(&id) {
            return *v;
        }
        let v = g.old.remove(&id).unwrap_or_else(v);
        if g.new.len() >= self.cap {
            g.turn();
        }
        g.new.insert(id, v);
        v
    }

    pub(crate) fn get(&self, id: K) -> Option<V> {
        let g = self.shard(id);
        g.new.get(&id).or_else(|| g.old.get(&id)).copied()
    }

    pub(crate) fn contains(&self, id: K) -> bool {
        self.get(id).is_some()
    }

    pub(crate) fn remove(&self, id: K) -> Option<V> {
        let mut g = self.shard(id);
        g.new.remove(&id).or_else(|| g.old.remove(&id))
    }

    /// Forget what is older than `age`, some of it only at twice that.
    pub(crate) fn sweep(&self, age: Duration) {
        for s in &self.shards {
            let mut g = s.0.lock().unwrap_or_else(PoisonError::into_inner);
            if g.since.elapsed() >= age {
                g.turn();
                let empty = HashMap::with_hasher(self.hasher.clone());
                let past = std::mem::replace(&mut g.new, empty);
                drop(g);
                drop(past);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let shards = self.shards.iter();
        let guards = shards.map(|s| s.0.lock().unwrap_or_else(PoisonError::into_inner));
        guards.map(|g| g.new.len() + g.old.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_of_the_engine_are_two_numbers() {
        assert_eq!(Rid::new("1234-567"), Some(Rid(1234, 567)));
        assert_eq!(Rid::new(""), None);
        // Anything else is told apart as well.
        let ids = [
            "1234-567", "567-1234", "01234-567", "+1234-567", "1234-", "-567", "1234", "1234-567-8",
            "0-1", "99999999999999999999999-1", "a", "b", "fedcba9876543210fedcba9876543210",
        ];
        let keys: std::collections::HashSet<_> =
            ids.iter().map(|id| Rid::new(id).unwrap()).collect();
        assert_eq!(keys.len(), ids.len());
        assert_eq!(Rid::new("a"), Rid::new("a"));
    }

    #[test]
    fn the_hash_spreads_consecutive_ids() {
        let mut shards = [0; SHARDS];
        let mut buckets = [0; 1024];
        let mut tags = [0; 128];
        for n in 0..65_536u64 {
            let h = ByRid::default().hash_one(Rid(1_000 + n / 50, 1 + n));
            shards[(h >> 32) as usize % SHARDS] += 1;
            buckets[h as usize % 1024] += 1;
            tags[(h >> 57) as usize] += 1;
        }
        assert!(shards.iter().all(|n| (180..340).contains(n)), "{shards:?}");
        assert!(buckets.iter().all(|n| (20..120).contains(n)), "{buckets:?}");
        assert!(tags.iter().all(|n| (350..700).contains(n)), "{tags:?}");
    }

    #[test]
    fn remembers_the_last_ones_and_stays_bounded() {
        let cap = SHARDS * 8;
        let recent: Recent<Rid, u64> = Recent::new(cap);
        let id = |n: u64| Rid(7, n);
        for n in 0..10_000 {
            recent.insert(id(n), n);
            assert!(recent.len() <= 2 * cap);
        }
        assert_eq!(recent.get_or_insert(id(9_999), || 0), 9_999);
        assert_eq!(recent.get_or_insert(id(1), || 42), 42);
        assert!(recent.contains(id(1)) && !recent.contains(id(2)));
        assert_eq!((recent.remove(id(1)), recent.remove(id(1))), (Some(42), None));
    }

    #[test]
    fn an_entry_in_use_outlives_the_sweeps() {
        let recent: Recent<Rid, char> = Recent::new(1000);
        recent.insert(Rid(1, 1), 'a');
        recent.insert(Rid(1, 2), 'b');
        for _ in 0..5 {
            recent.sweep(Duration::ZERO);
            assert_eq!(recent.get_or_insert(Rid(1, 1), || 'x'), 'a');
        }
        assert!(!recent.contains(Rid(1, 2)));
        recent.sweep(Duration::from_secs(60));
        assert_eq!(recent.len(), 1);
    }
}

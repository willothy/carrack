//! In-memory token buckets, one per key, per replica.

use std::{
    collections::HashMap,
    fmt,
    hash::Hash,
    str::FromStr,
    sync::Mutex,
    time::{Duration, Instant},
};

use carrack_core::gc::Period;

/// A token bucket's shape: up to `count` at once, refilling `count` every
/// `per`. Written `20/1m`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    pub count: u32,
    pub per: Duration,
}

impl FromStr for Rate {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let invalid = || format!("invalid rate {s:?}: use a count and a period, like 20/1m");
        let (count, per) = s.trim().split_once('/').ok_or_else(invalid)?;
        let count: u32 = count.trim().parse().map_err(|_| invalid())?;
        let per = per.trim().parse::<Period>().map_err(|_| invalid())?.0.to_std().map_err(|_| invalid())?;
        if count == 0 || per.is_zero() {
            return Err(format!("rate {s:?} allows nothing; use off to disable the limit"));
        }
        Ok(Self { count, per })
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let period = chrono::TimeDelta::from_std(self.per).map(Period).map_err(|_| fmt::Error)?;
        write!(f, "{}/{period}", self.count)
    }
}

/// A rate, or `off`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimit(pub Option<Rate>);

impl FromStr for RateLimit {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "off" => Ok(Self(None)),
            rate => rate.parse().map(|rate| Self(Some(rate))),
        }
    }
}

impl fmt::Display for RateLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(rate) => rate.fmt(f),
            None => f.write_str("off"),
        }
    }
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

struct State<K> {
    buckets: HashMap<K, Bucket>,
    pruned: Instant,
}

/// A bucket per key. A key without a bucket has a full one, so buckets that
/// refill are dropped once per period and memory follows the keys that were
/// limited recently.
pub(crate) struct Buckets<K> {
    rate: Rate,
    state: Mutex<State<K>>,
}

impl<K: Eq + Hash> Buckets<K> {
    pub fn new(rate: Rate) -> Self {
        Self { rate, state: Mutex::new(State { buckets: HashMap::new(), pruned: Instant::now() }) }
    }

    fn per_second(&self) -> f64 {
        f64::from(self.rate.count) / self.rate.per.as_secs_f64()
    }

    /// How long until a bucket holding `tokens` has one.
    fn wait(&self, tokens: f64) -> Duration {
        Duration::from_secs_f64((1.0 - tokens).max(0.0) / self.per_second())
    }

    fn with<T>(&self, key: K, now: Instant, change: impl FnOnce(&mut f64) -> T) -> T {
        let (full, per_second) = (f64::from(self.rate.count), self.per_second());
        let mut state = self.state.lock().expect("rate limit buckets poisoned");
        if now.saturating_duration_since(state.pruned) >= self.rate.per {
            state.pruned = now;
            state
                .buckets
                .retain(|_, b| b.tokens + now.saturating_duration_since(b.at).as_secs_f64() * per_second < full);
        }
        let bucket = state.buckets.entry(key).or_insert(Bucket { tokens: full, at: now });
        bucket.tokens = (bucket.tokens + now.saturating_duration_since(bucket.at).as_secs_f64() * per_second).min(full);
        bucket.at = now;
        change(&mut bucket.tokens)
    }

    /// Takes a token, or says how long until one is available.
    pub fn take(&self, key: K, now: Instant) -> Result<(), Duration> {
        self.with(key, now, |tokens| {
            if *tokens >= 1.0 {
                *tokens -= 1.0;
                Ok(())
            } else {
                Err(self.wait(*tokens))
            }
        })
    }

    /// Whether a token is available, without taking it.
    pub fn check(&self, key: &K, now: Instant) -> Result<(), Duration> {
        let state = self.state.lock().expect("rate limit buckets poisoned");
        let Some(bucket) = state.buckets.get(key) else { return Ok(()) };
        let tokens = bucket.tokens + now.saturating_duration_since(bucket.at).as_secs_f64() * self.per_second();
        if tokens >= 1.0 { Ok(()) } else { Err(self.wait(tokens)) }
    }

    /// Takes a token if there is one: what a failure costs.
    pub fn charge(&self, key: K, now: Instant) {
        self.with(key, now, |tokens| *tokens = (*tokens - 1.0).max(0.0));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.state.lock().unwrap().buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_parse() {
        assert_eq!("20/1m".parse::<Rate>().unwrap(), Rate { count: 20, per: Duration::from_secs(60) });
        assert_eq!("20/1m".parse::<Rate>().unwrap().to_string(), "20/1m");
        assert_eq!("off".parse::<RateLimit>().unwrap(), RateLimit(None));
        for bad in ["20", "0/1m", "20/0", "x/1m", "20/1x"] {
            assert!(bad.parse::<Rate>().is_err(), "{bad}");
        }
    }

    #[test]
    fn buckets_drain_and_refill() {
        let buckets = Buckets::new("2/1s".parse().unwrap());
        let start = Instant::now();
        assert!(buckets.take("a", start).is_ok());
        assert!(buckets.take("a", start).is_ok());
        let wait = buckets.take("a", start).unwrap_err();
        assert_eq!(wait, Duration::from_millis(500));
        assert!(buckets.take("b", start).is_ok(), "keys have their own buckets");
        assert!(buckets.take("a", start + Duration::from_millis(500)).is_ok());
        assert!(buckets.check(&"a", start + Duration::from_millis(500)).is_err());
        assert!(buckets.check(&"unknown", start).is_ok());
    }

    #[test]
    fn charges_floor_at_empty() {
        let buckets = Buckets::new("2/1m".parse().unwrap());
        let start = Instant::now();
        for _ in 0..5 {
            buckets.charge("ip", start);
        }
        assert_eq!(buckets.check(&"ip", start).unwrap_err(), Duration::from_secs(30));
        assert!(buckets.check(&"ip", start + Duration::from_secs(30)).is_ok());
    }

    #[test]
    fn full_buckets_are_pruned() {
        let buckets = Buckets::new("1/1s".parse().unwrap());
        let start = Instant::now();
        for key in 0..100 {
            buckets.take(key, start).unwrap();
        }
        assert_eq!(buckets.len(), 100);
        buckets.take(1000, start + Duration::from_secs(2)).unwrap();
        assert_eq!(buckets.len(), 1, "every refilled bucket is gone");
    }
}

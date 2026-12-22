//! Zero-Redis GCRA Token-Bucket Rate Limiter with throttled eviction, hard bucket cap & overflow-safe Duration math.

use async_trait::async_trait;
use cobordum_domain::error::DomainResult;
use cobordum_ports::rate_limit::{RateLimitDecision, RateLimiterPort};
use dashmap::DashMap;
use sha2::{Digest as _, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const EVICTION_THRESHOLD: usize = 4096;
const MAX_BUCKETS: usize = 65_536;
/// Cap computed emission / burst intervals at 1 year so `Duration::from_secs_f64` and `Instant::checked_add` can never panic.
const MAX_SAFE_DURATION_SECS: f64 = 365.0 * 24.0 * 3600.0;

#[derive(Debug)]
pub struct InMemoryGcraRateLimiter {
    /// Theoretical Arrival Time (TAT) per bucket key. Keys can contain input
    /// from anonymous callers, so store a digest to fix the size of each entry.
    tat_map: DashMap<[u8; 32], Instant>,
    started_at: Instant,
    /// Elapsed seconds since `started_at` of the last eviction pass (throttles O(N) sweeps to <= 1/sec).
    last_evict_sec: AtomicU64,
    max_buckets: usize,
}

impl Default for InMemoryGcraRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryGcraRateLimiter {
    pub fn new() -> Self {
        Self::with_max_buckets(MAX_BUCKETS)
    }

    pub fn with_max_buckets(max_buckets: usize) -> Self {
        Self {
            tat_map: DashMap::new(),
            started_at: Instant::now(),
            last_evict_sec: AtomicU64::new(0),
            max_buckets: max_buckets.max(1),
        }
    }

    fn maybe_evict_expired(&self, now: Instant) -> bool {
        let elapsed_sec = now.saturating_duration_since(self.started_at).as_secs() + 1;
        let prev = self.last_evict_sec.load(Ordering::Relaxed);
        if elapsed_sec <= prev {
            return false;
        }
        if self
            .last_evict_sec
            .compare_exchange(prev, elapsed_sec, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.tat_map.retain(|_, tat| *tat > now);
            return true;
        }
        false
    }

    fn safe_duration_from_secs(secs: f64) -> Option<Duration> {
        if !secs.is_finite() || secs <= 0.0 {
            return None;
        }
        let clamped = secs.min(MAX_SAFE_DURATION_SECS);
        Duration::try_from_secs_f64(clamped).ok()
    }
}

#[async_trait]
impl RateLimiterPort for InMemoryGcraRateLimiter {
    async fn check(
        &self,
        bucket_key: &str,
        limit_per_window: u64,
        window_seconds: u64,
        burst: u64,
    ) -> DomainResult<RateLimitDecision> {
        if limit_per_window == 0 || window_seconds == 0 {
            return Ok(RateLimitDecision {
                allowed: true,
                retry_after_seconds: 0,
                remaining: u64::MAX,
            });
        }
        let now = Instant::now();
        let bucket_key: [u8; 32] = Sha256::digest(bucket_key.as_bytes()).into();

        // Throttled expired-entry sweep (at most once per second) prevents O(N) scans per request.
        if self.tat_map.len() >= EVICTION_THRESHOLD {
            let _ = self.maybe_evict_expired(now);
        }

        // Enforce hard bucket cap so key-spray DoS cannot grow memory unboundedly.
        if !self.tat_map.contains_key(&bucket_key) && self.tat_map.len() >= self.max_buckets {
            let _ = self.maybe_evict_expired(now);
            if self.tat_map.len() >= self.max_buckets {
                return Ok(RateLimitDecision {
                    allowed: false,
                    retry_after_seconds: 1,
                    remaining: 0,
                });
            }
        }

        let emission_secs = (window_seconds as f64) / (limit_per_window as f64);
        let Some(emission_interval) = Self::safe_duration_from_secs(emission_secs) else {
            return Ok(RateLimitDecision {
                allowed: true,
                retry_after_seconds: 0,
                remaining: burst.max(1),
            });
        };
        let burst_factor = (burst.max(1) as f64).min(MAX_SAFE_DURATION_SECS);
        let burst_secs = emission_interval.as_secs_f64() * burst_factor;
        let burst_tolerance =
            Self::safe_duration_from_secs(burst_secs).unwrap_or(emission_interval);

        let mut entry = self.tat_map.entry(bucket_key).or_insert(now);
        let tat = (*entry).max(now);
        let new_tat = tat.checked_add(emission_interval).unwrap_or(tat);
        let allow_at = new_tat.checked_sub(burst_tolerance).unwrap_or(now);

        if now < allow_at {
            let wait = allow_at.saturating_duration_since(now);
            return Ok(RateLimitDecision {
                allowed: false,
                retry_after_seconds: wait.as_secs().max(1),
                remaining: 0,
            });
        }

        *entry = new_tat;
        let used = new_tat.saturating_duration_since(now);
        let remaining_dur = burst_tolerance.saturating_sub(used);
        let em_secs = emission_interval.as_secs_f64();
        let remaining = if em_secs > 0.0 && em_secs.is_finite() {
            let ratio = remaining_dur.as_secs_f64() / em_secs;
            if ratio.is_finite() && ratio >= 0.0 {
                ratio.floor().min(u64::MAX as f64) as u64
            } else {
                0
            }
        } else {
            0
        };
        Ok(RateLimitDecision {
            allowed: true,
            retry_after_seconds: 0,
            remaining,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_gcra_burst_limit() {
        let rl = InMemoryGcraRateLimiter::new();
        for _ in 0..3 {
            let d = rl.check("user:1", 3, 60, 3).await.unwrap();
            assert!(d.allowed);
        }
        let blocked = rl.check("user:1", 3, 60, 3).await.unwrap();
        assert!(!blocked.allowed);
        assert!(blocked.retry_after_seconds >= 1);
    }

    #[tokio::test]
    async fn handles_extreme_limits_and_burst_without_overflow_panic() {
        let rl = InMemoryGcraRateLimiter::new();
        let d1 = rl.check("extreme:1", 1, u64::MAX, u64::MAX).await.unwrap();
        assert!(d1.allowed);
        let d2 = rl.check("extreme:2", u64::MAX, 1, 1).await.unwrap();
        assert!(d2.allowed);
        let d3 = rl.check("extreme:3", 0, 60, 10).await.unwrap();
        assert!(d3.allowed);
    }

    #[tokio::test]
    async fn enforces_hard_bucket_cap_under_key_spray() {
        let rl = InMemoryGcraRateLimiter::with_max_buckets(4);
        for i in 0..4 {
            let d = rl.check(&format!("spray:{i}"), 10, 60, 10).await.unwrap();
            assert!(d.allowed);
        }
        // 5th distinct active key is rejected rather than growing RAM past cap
        let denied = rl.check("spray:overflow", 10, 60, 10).await.unwrap();
        assert!(!denied.allowed);
        assert_eq!(rl.tat_map.len(), 4);
        // Existing keys still work
        let existing = rl.check("spray:0", 10, 60, 10).await.unwrap();
        assert!(existing.allowed);
    }
}

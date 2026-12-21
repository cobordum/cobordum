//! Zero-Redis GCRA Token-Bucket Rate Limiter.

use async_trait::async_trait;
use cobordum_domain::error::DomainResult;
use cobordum_ports::rate_limit::{RateLimitDecision, RateLimiterPort};
use dashmap::DashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct InMemoryGcraRateLimiter {
    /// Theoretical Arrival Time (TAT) per bucket key.
    tat_map: DashMap<String, Instant>,
}

impl InMemoryGcraRateLimiter {
    pub fn new() -> Self {
        Self::default()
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
        let emission_interval =
            Duration::from_secs_f64((window_seconds as f64) / (limit_per_window as f64));
        let burst_tolerance = emission_interval.mul_f64(burst.max(1) as f64);

        let mut entry = self.tat_map.entry(bucket_key.to_owned()).or_insert(now);
        let tat = (*entry).max(now);
        let new_tat = tat + emission_interval;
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
        let remaining = (remaining_dur.as_secs_f64() / emission_interval.as_secs_f64()).floor() as u64;
        Ok(RateLimitDecision {
            allowed: true,
            retry_after_seconds: 0,
            remaining,
        })
    }
}

#[cfg(test)]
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
}

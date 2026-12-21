use chrono::{DateTime, Utc};
use uuid::Uuid;

pub trait ClockPort: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

pub trait IdGeneratorPort: Send + Sync {
    fn next_uuid(&self) -> Uuid;
    fn random_bytes(&self, len: usize) -> Vec<u8>;
}

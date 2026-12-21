use chrono::{DateTime, Utc};
use cobordum_ports::clock::{ClockPort, IdGeneratorPort};
use rand::RngCore;
use uuid::Uuid;

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl ClockPort for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemIdGenerator;

impl IdGeneratorPort for SystemIdGenerator {
    fn next_uuid(&self) -> Uuid {
        Uuid::now_v7()
    }

    fn random_bytes(&self, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        buf
    }
}

//! Bounded JSON payload of a history checkpoint. The disk envelope is verified
//! by the caller before any payload reaches this module.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io;

pub(super) const MINUTE: u64 = 60_000;
pub(super) const DAY: u64 = MINUTE * 1440;
pub(super) const MAX_CHECKPOINT: u64 = 32 << 20;

pub(super) type Bytes = [u64; 2];

#[derive(Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Window {
    // [UTC bucket start (ms), received from clients, sent to clients].
    pub(super) points: VecDeque<[u64; 3]>,
    #[serde(skip)]
    pub(super) sum: Bytes,
}

impl Window {
    pub(super) fn validate(&mut self, step: u64, count: usize) -> bool {
        let mut last = None;
        self.sum = [0, 0];
        if self.points.len() > count {
            return false;
        }
        for &[time, rx, tx] in &self.points {
            if time % step != 0 || last.is_some_and(|t| t >= time) {
                return false;
            }
            last = Some(time);
            self.sum[0] = self.sum[0].saturating_add(rx);
            self.sum[1] = self.sum[1].saturating_add(tx);
        }
        true
    }
}

#[derive(Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Series {
    pub(super) minutes: Window,
    pub(super) days: Window,
    pub(super) last_seen: u64,
    pub(super) step: u64,
    #[serde(skip)]
    pub(super) previous: Bytes,
}

impl Series {
    fn validate(&mut self) -> bool {
        let step = self.step.max(MINUTE);
        [1, 5, 15, 30, 60]
            .iter()
            .any(|factor| step == MINUTE * factor)
            && self.minutes.validate(step, (DAY / step) as usize)
            && self.days.validate(DAY, 30)
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Checkpoint {
    pub(super) salt: [u8; 16],
    pub(super) network: Series,
    pub(super) accounts: BTreeMap<String, Series>,
}

impl Checkpoint {
    pub(super) fn decode(payload: &[u8]) -> io::Result<Self> {
        if payload.len() as u64 > MAX_CHECKPOINT - 32 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut value: Self =
            serde_json::from_slice(payload).map_err(|_| io::ErrorKind::InvalidData)?;
        // users.json is limited to 256 KiB and at least 39 bytes per account.
        if value.accounts.len() > 7000
            || value.network.step != 0
            || !value.network.validate()
            || value
                .accounts
                .values()
                .map(|s| s.minutes.points.len())
                .sum::<usize>()
                > 230400
            || !value
                .accounts
                .iter_mut()
                .all(|(id, series)| id.len() == 64 && series.validate())
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(value)
    }
}

//! Limits on the failed sign-ins of an address and of a client.
//!
//! The SMTP and web servers count the failures in a [`Throttle`], to slow
//! down anyone guessing passwords.

use std::{collections::HashMap, sync::Mutex};

/// Window in which failed sign-ins are counted, in milliseconds.
const THROTTLE_WINDOW: i64 = 15 * 60 * 1000;

/// Failed sign-ins allowed for an address in a window.
pub const ADDRESS_FAILURES: u32 = 5;

/// Failed sign-ins allowed for a client in a window, higher than for an
/// address, as many people may share the address of a proxy.
pub const CLIENT_FAILURES: u32 = 50;

/// Most addresses and clients whose failures are remembered at once.
const THROTTLE_ENTRIES: usize = 10_000;

/// Counts failed sign-ins in a window of time, by key.
#[derive(Debug, Default)]
pub struct Throttle {
    /// Key to the number of failures and the start of their window.
    failures: Mutex<HashMap<String, (u32, i64)>>,
}

impl Throttle {
    /// Tells whether `key` may try again, having failed less than `limit`
    /// times in the current window.
    pub fn allowed(&self, key: &str, limit: u32, now: i64) -> bool {
        let failures = self.failures.lock().unwrap();
        match failures.get(key) {
            Some((count, start)) if now - start < THROTTLE_WINDOW => *count < limit,
            _ => true,
        }
    }

    /// Records a failure of `key`, forgetting the oldest keys when too
    /// many are remembered.
    pub fn fail(&self, key: &str, now: i64) {
        let mut failures = self.failures.lock().unwrap();
        if failures.len() >= THROTTLE_ENTRIES && !failures.contains_key(key) {
            failures.retain(|_, (_, start)| now - *start < THROTTLE_WINDOW);
            if failures.len() >= THROTTLE_ENTRIES {
                if let Some(oldest) = failures
                    .iter()
                    .min_by_key(|(_, (_, start))| *start)
                    .map(|(key, _)| key.clone())
                {
                    failures.remove(&oldest);
                }
            }
        }
        let entry = failures.entry(key.to_string()).or_insert((0, now));
        if now - entry.1 >= THROTTLE_WINDOW {
            *entry = (0, now);
        }
        entry.0 += 1;
    }

    /// Forgets the failures of `key`.
    pub fn clear(&self, key: &str) {
        self.failures.lock().unwrap().remove(key);
    }

    /// Returns how many keys are remembered.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.failures.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_throttle() {
        let throttle = Throttle::default();
        for _ in 0..3 {
            assert!(throttle.allowed("a", 3, 1000));
            throttle.fail("a", 1000);
        }
        assert!(!throttle.allowed("a", 3, 1000));
        assert!(throttle.allowed("b", 3, 1000));

        // The window passes, and the count starts again
        assert!(throttle.allowed("a", 3, 1000 + THROTTLE_WINDOW));
        throttle.fail("a", 1000 + THROTTLE_WINDOW);
        assert!(throttle.allowed("a", 3, 1000 + THROTTLE_WINDOW));

        throttle.fail("a", 1000 + THROTTLE_WINDOW);
        throttle.fail("a", 1000 + THROTTLE_WINDOW);
        assert!(!throttle.allowed("a", 3, 1000 + THROTTLE_WINDOW));
        throttle.clear("a");
        assert!(throttle.allowed("a", 3, 1000 + THROTTLE_WINDOW));
    }

    #[test]
    fn test_throttle_bounded() {
        let throttle = Throttle::default();
        for index in 0..THROTTLE_ENTRIES {
            throttle.fail(&index.to_string(), index as i64);
        }
        assert_eq!(throttle.len(), THROTTLE_ENTRIES);

        // The oldest key is forgotten for a new one
        throttle.fail("new", THROTTLE_ENTRIES as i64);
        assert_eq!(throttle.len(), THROTTLE_ENTRIES);
        assert!(throttle.allowed("0", 1, THROTTLE_ENTRIES as i64));
        assert!(!throttle.allowed("new", 1, THROTTLE_ENTRIES as i64));

        // Expired keys are dropped first
        throttle.fail("later", THROTTLE_WINDOW * 10);
        assert_eq!(throttle.len(), 1);
    }
}

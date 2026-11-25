use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

/// fixed-window-ish sliding counts: enough to blunt brute force, nothing more
#[derive(Default)]
pub struct RateLimits {
    inner: Mutex<std::collections::HashMap<String, VecDeque<Instant>>>,
}

impl RateLimits {
    /// record one hit and return true if the key is over its per-hour budget
    pub fn over(&self, key: &str, max_per_hour: usize) -> bool {
        let mut map = self.inner.lock().unwrap();
        let window = &mut map.entry(key.to_string()).or_default();
        let now = Instant::now();
        while window.front().is_some_and(|t| now.duration_since(*t).as_secs() > 3600) {
            window.pop_front();
        }
        window.push_back(now);
        window.len() > max_per_hour
    }
}

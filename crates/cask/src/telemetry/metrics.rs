use serde::{Deserialize, Serialize};

/// Exact percentile latency summary computed from nanosecond samples.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct LatencyStats {
    pub count: usize,
    pub min_us: f64,
    pub mean_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub ops_per_sec: f64,
}

impl LatencyStats {
    pub fn from_nanos(samples_ns: &[u64]) -> Self {
        if samples_ns.is_empty() {
            return Self::default();
        }
        let mut sorted = samples_ns.to_vec();
        sorted.sort_unstable();
        let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
        let mean_ns = (sum as f64) / (sorted.len() as f64);
        let ops_per_sec = if mean_ns > 0.0 {
            1_000_000_000.0 / mean_ns
        } else {
            0.0
        };

        Self {
            count: sorted.len(),
            min_us: (sorted[0] as f64) / 1_000.0,
            mean_us: mean_ns / 1_000.0,
            p50_us: (percentile(&sorted, 50.0) as f64) / 1_000.0,
            p95_us: (percentile(&sorted, 95.0) as f64) / 1_000.0,
            p99_us: (percentile(&sorted, 99.0) as f64) / 1_000.0,
            max_us: (*sorted.last().unwrap() as f64) / 1_000.0,
            ops_per_sec,
        }
    }
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((pct / 100.0) * ((sorted.len() - 1) as f64)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

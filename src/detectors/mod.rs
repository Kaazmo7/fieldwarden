pub mod config;
pub mod file_tamper;
pub mod kill_list;
pub mod lineage;
pub mod masquerade;
pub mod recon;

use crate::alerts::Alert;
use crate::events::HostEvent;

/// Every detector is a pure function of the accumulated event log --
/// stateless, independently unit-testable, and re-run over the growing log
/// on every new event the same way NetSentry-IDS's and ModbusGuard's
/// detectors are. `Engine` (see `engine.rs`) owns the dedup layer that turns
/// "re-derives the same finding every tick" into "alerts once."
pub trait Detector {
    fn name(&self) -> &'static str;
    fn analyze(&self, events: &[HostEvent]) -> Vec<Alert>;
}

/// Groups already-sorted `(timestamp, item)` pairs into bursts where no gap
/// between consecutive items exceeds `max_gap` seconds. Shared by the
/// kill-list, file-tamper, and recon detectors -- the same gap-based
/// session-clustering idea as NetSentry-IDS's port-scan detector, generalized
/// over an arbitrary item type instead of a raw event.
pub fn cluster_by_gap<T: Clone>(items: &[(f64, T)], max_gap: f64) -> Vec<Vec<(f64, T)>> {
    let mut clusters: Vec<Vec<(f64, T)>> = Vec::new();
    for item in items {
        match clusters.last_mut() {
            Some(cluster) if item.0 - cluster.last().unwrap().0 <= max_gap => {
                cluster.push(item.clone());
            }
            _ => clusters.push(vec![item.clone()]),
        }
    }
    clusters
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_by_gap_splits_on_large_gaps_and_merges_small_ones() {
        let items = vec![(0.0, "a"), (0.5, "b"), (1.0, "c"), (10.0, "d"), (10.2, "e")];
        let clusters = cluster_by_gap(&items, 1.0);
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[0].len(), 3);
        assert_eq!(clusters[1].len(), 2);
    }
}

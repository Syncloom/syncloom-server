//! Running downloads through public links, so the owner can watch them. Kept in memory only: a restart forgets
//! the live view, never the download counter. Nothing about the downloader is recorded.
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::{Duration, Instant},
};
use syncloom_core::api::TransferDto;
use uuid::Uuid;

/// Without a request for this long, an unfinished download counts as stopped. One chunk may take a while on a slow line.
const STOPPED_AFTER: Duration = Duration::from_secs(90);
/// How long finished and stopped downloads stay visible.
const KEEP_DONE: Duration = Duration::from_secs(60);
const KEEP_STOPPED: Duration = Duration::from_secs(600);
/// Anyone with a link can start downloads, so the memory they take is bounded. Beyond this they are not tracked.
const MAX_PER_LINK: usize = 50;
const MAX_TOTAL: usize = 2000;

struct Transfer {
    node: Uuid,
    /// Chunk sizes by hash, and those already sent.
    chunks: HashMap<String, u64>,
    sent_chunks: HashSet<String>,
    total: u64,
    sent: u64,
    started: Instant,
    last: Instant,
}

impl Transfer {
    fn done(&self) -> bool {
        self.sent_chunks.len() == self.chunks.len()
    }
}

#[derive(Default)]
pub struct Transfers(Mutex<HashMap<(Uuid, Uuid), Transfer>>);

fn prune(map: &mut HashMap<(Uuid, Uuid), Transfer>, now: Instant) {
    map.retain(|_, t| now.duration_since(t.last) < if t.done() { KEEP_DONE } else { KEEP_STOPPED });
}

impl Transfers {
    pub fn start(&self, link: Uuid, download: Uuid, node: Uuid, chunks: HashMap<String, u64>) {
        let now = Instant::now();
        let mut map = self.0.lock().unwrap();
        prune(&mut map, now);
        if !map.contains_key(&(link, download)) && (map.len() >= MAX_TOTAL || map.keys().filter(|k| k.0 == link).count() >= MAX_PER_LINK) {
            return;
        }
        let total = chunks.values().sum();
        map.insert((link, download), Transfer { node, chunks, sent_chunks: HashSet::new(), total, sent: 0, started: now, last: now });
    }

    /// A chunk was handed out. Asking for one again does not count twice.
    pub fn sent(&self, link: Uuid, download: Uuid, hash: &str) {
        if let Some(t) = self.0.lock().unwrap().get_mut(&(link, download)) {
            let Some(&size) = t.chunks.get(hash) else { return };
            t.last = Instant::now();
            if t.sent_chunks.insert(hash.to_string()) {
                t.sent += size;
            }
        }
    }

    /// The downloads of one link, oldest first.
    pub fn of(&self, link: Uuid) -> Vec<TransferDto> {
        let now = Instant::now();
        let mut map = self.0.lock().unwrap();
        prune(&mut map, now);
        let mut list: Vec<&Transfer> = map.iter().filter(|(k, _)| k.0 == link).map(|(_, t)| t).collect();
        list.sort_by_key(|t| t.started);
        list.into_iter()
            .map(|t| {
                let state = if t.done() { "done" } else if now.duration_since(t.last) >= STOPPED_AFTER { "stopped" } else { "active" };
                TransferDto { node_id: t.node.to_string(), sent: t.sent, total: t.total, state: state.into() }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_counts_each_chunk_once_and_is_bounded() {
        let t = Transfers::default();
        let (link, dl) = (Uuid::new_v4(), Uuid::new_v4());
        t.start(link, dl, Uuid::new_v4(), HashMap::from([("a".into(), 10), ("b".into(), 30)]));
        t.sent(link, dl, "a");
        t.sent(link, dl, "a");
        t.sent(link, dl, "unknown");
        let now = &t.of(link)[0];
        assert_eq!((now.sent, now.total, now.state.as_str()), (10, 40, "active"));
        t.sent(link, dl, "b");
        assert_eq!(t.of(link)[0].state, "done");
        for _ in 0..MAX_PER_LINK + 5 {
            t.start(link, Uuid::new_v4(), Uuid::new_v4(), HashMap::new());
        }
        assert_eq!(t.of(link).len(), MAX_PER_LINK);
    }
}

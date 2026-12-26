//! Bounded asynchronous side-channel sink (M9 Step 2).
//!
//! Implements the "near-sync / far-async" boundary without a heavyweight async
//! runtime: a bounded `sync_channel` feeds a single dedicated consumer thread,
//! which is the sole writer for that sink. Single-consumer ownership keeps
//! logical sequence allocation deterministic and replayable, while the fixed
//! queue capacity caps memory (no unbounded buffers).
//!
//! Scope: side-channel work only (log export / trace flush / telemetry queue).
//! Device I/O, writes, erases and M0 authorization remain strictly synchronous.

use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;

/// Default bounded queue depth (small and fixed; independent of CPU count).
pub const DEFAULT_CAPACITY: usize = 256;

/// Error returned when the bounded queue is full or the worker has stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkError {
    QueueFull,
    Stopped,
}

/// A single-consumer bounded sink. Dropping the sender side shuts down the
/// worker after draining queued items.
pub(crate) struct BoundedSink<T: Send + 'static> {
    tx: Option<SyncSender<T>>,
    worker: Option<JoinHandle<()>>,
}

impl<T: Send + 'static> BoundedSink<T> {
    /// Spawn a worker with `handler` as the sole consumer of queued items.
    /// Capacity is clamped to `1..=4096` so the queue is always bounded.
    pub(crate) fn spawn(capacity: usize, mut handler: impl FnMut(T) + Send + 'static) -> Self {
        let cap = capacity.clamp(1, 4096);
        let (tx, rx) = sync_channel::<T>(cap);
        let worker = std::thread::spawn(move || {
            for item in rx {
                handler(item);
            }
        });
        Self {
            tx: Some(tx),
            worker: Some(worker),
        }
    }

    /// Non-blocking enqueue: never grows memory beyond capacity; returns
    /// `QueueFull` instead of silently dropping or blocking the main path.
    pub(crate) fn try_send(&self, item: T) -> Result<(), SinkError> {
        match &self.tx {
            Some(tx) => tx.try_send(item).map_err(|e| match e {
                TrySendError::Full(_) => SinkError::QueueFull,
                TrySendError::Disconnected(_) => SinkError::Stopped,
            }),
            None => Err(SinkError::Stopped),
        }
    }

    /// Close the queue and wait for the worker to drain all pending items.
    pub(crate) fn shutdown(mut self) {
        self.tx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Cloneable producer handle (the worker remains the unique consumer).
pub(crate) struct SenderHandle<T: Send + 'static>(SyncSender<T>);

impl<T: Send + 'static> Clone for SenderHandle<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Send + 'static> SenderHandle<T> {
    pub(crate) fn try_send(&self, item: T) -> Result<(), SinkError> {
        self.0.try_send(item).map_err(|e| match e {
            TrySendError::Full(_) => SinkError::QueueFull,
            TrySendError::Disconnected(_) => SinkError::Stopped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn single_consumer_assigns_contiguous_logical_seq() {
        let out = Arc::new(Mutex::new(Vec::<(usize, u64)>::new()));
        let sink_out = out.clone();
        let sink = BoundedSink::spawn(16, move |(producer, payload): (usize, u64)| {
            // Logical sequence is assigned by the single consumer, never by
            // wall-clock time or producer threads: replay is deterministic.
            let mut v = sink_out.lock().unwrap();
            let seq = v.len() as u64;
            v.push((producer, payload + seq));
        });
        let handles: Vec<_> = (0..4)
            .map(|p| {
                let tx = SenderHandle(sink.tx.as_ref().unwrap().clone());
                std::thread::spawn(move || {
                    for i in 0..20u64 {
                        loop {
                            match tx.try_send((p, i)) {
                                Ok(()) => break,
                                Err(SinkError::QueueFull) => std::thread::yield_now(),
                                Err(e) => panic!("unexpected sink error: {e:?}"),
                            }
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        sink.shutdown();
        let v = out.lock().unwrap();
        assert_eq!(v.len(), 80);
        assert_eq!(
            v.iter()
                .map(|(p, _)| *p)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            4
        );
    }

    #[test]
    fn bounded_queue_rejects_overflow_without_unbounded_growth() {
        let sink = BoundedSink::spawn(2, |_: u64| {
            std::thread::sleep(std::time::Duration::from_millis(20))
        });
        assert_eq!(sink.try_send(1), Ok(()));
        assert_eq!(sink.try_send(2), Ok(()));
        assert_eq!(sink.try_send(3), Err(SinkError::QueueFull));
        sink.shutdown();
    }
}

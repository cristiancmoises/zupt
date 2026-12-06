// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::index::EncodedBlock;
use std::io;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread::{self, JoinHandle};

struct Slot {
    input: SyncSender<EncodedBlock>,
    output: Receiver<io::Result<Vec<u8>>>,
}

pub(super) struct Pool {
    slots: Vec<Slot>,
    workers: Vec<JoinHandle<()>>,
}

impl Pool {
    pub fn start(requested: usize) -> Option<Self> {
        let count = if requested == 0 {
            thread::available_parallelism().map_or(1, usize::from)
        } else {
            requested.min(64)
        };
        if count < 2 {
            return None;
        }
        let mut pool = Self {
            slots: Vec::new(),
            workers: Vec::new(),
        };
        for _ in 0..count.min(64) {
            let (input, jobs) = sync_channel::<EncodedBlock>(1);
            let (results, output) = sync_channel(1);
            let worker = thread::Builder::new().spawn(move || {
                while let Ok(block) = jobs.recv() {
                    if results.send(block.decode()).is_err() {
                        break;
                    }
                }
            });
            let Ok(worker) = worker else { break };
            pool.workers.push(worker);
            pool.slots.push(Slot { input, output });
        }
        (pool.slots.len() > 1).then_some(pool)
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn submit(&self, slot: usize, block: EncodedBlock) -> io::Result<()> {
        self.slots[slot]
            .input
            .send(block)
            .map_err(|_| io::Error::other("decompression worker stopped"))
    }

    pub fn drain(
        &self,
        count: usize,
        consume: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        for slot in &self.slots[..count] {
            let data = slot
                .output
                .recv()
                .map_err(|_| io::Error::other("decompression worker stopped"))??;
            consume(&data)?;
        }
        Ok(())
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.slots.clear();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

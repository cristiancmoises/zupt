// SPDX-License-Identifier: AGPL-3.0-or-later
//! One outstanding block per worker, drained in submission order.
use super::{encode_data, seeded_xxh64, write_frame, xxh64, Compression, MemberData};
use std::io::{self, Read, Seek, Write};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread::{self, JoinHandle};

struct Block {
    raw_len: usize,
    checksum: u64,
    codec: u8,
    payload: Vec<u8>,
}

struct Slot {
    input: SyncSender<Vec<u8>>,
    output: Receiver<io::Result<Block>>,
}

pub(super) struct Pool {
    slots: Vec<Slot>,
    workers: Vec<JoinHandle<()>>,
}

fn worker_limit(requested: usize, block_size: usize) -> usize {
    // Limit outstanding raw blocks to 64 MiB in parallel. Encoded payloads
    // and codec scratch are additional, bounded by the same slot count.
    let budget = (64 << 20) / block_size;
    let count = if requested == 0 {
        thread::available_parallelism().map_or(1, usize::from)
    } else {
        requested
    };
    count.min(64).min(budget).max(1)
}

impl Pool {
    pub(super) fn start(
        requested: usize,
        compression: Compression,
        block_size: usize,
    ) -> Option<Self> {
        let count = worker_limit(requested, block_size);
        if count == 1 {
            return None;
        }
        let mut pool = Self {
            slots: Vec::new(),
            workers: Vec::new(),
        };
        for _ in 0..count {
            let (input, jobs) = sync_channel::<Vec<u8>>(1);
            let (results, output) = sync_channel(1);
            let worker = thread::Builder::new().spawn(move || {
                while let Ok(raw) = jobs.recv() {
                    let raw_len = raw.len();
                    let checksum = xxh64(&raw);
                    let result =
                        encode_data(compression, &raw, checksum).map(|(codec, encoded)| Block {
                            raw_len,
                            checksum,
                            codec,
                            payload: encoded.unwrap_or(raw),
                        });
                    if results.send(result).is_err() {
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

    pub(super) fn member(
        &self,
        out: &mut (impl Write + Seek),
        file: &mut impl Read,
        size: u64,
        block_size: usize,
    ) -> io::Result<MemberData> {
        let mut entry = MemberData::flat(out.stream_position()?, size, block_size)?;
        let mut remaining = size;
        while remaining > 0 {
            let count = remaining
                .div_ceil(block_size as u64)
                .min(self.slots.len() as u64) as usize;
            let slots = &self.slots[..count];
            for slot in slots {
                let len = remaining.min(block_size as u64) as usize;
                let mut raw = Vec::new();
                raw.try_reserve_exact(len)?;
                raw.resize(len, 0);
                file.read_exact(&mut raw)?;
                entry.hash = seeded_xxh64(&raw, entry.hash);
                slot.input
                    .send(raw)
                    .map_err(|_| io::Error::other("compression worker stopped"))?;
                remaining -= len as u64;
            }
            for slot in slots {
                let block = slot
                    .output
                    .recv()
                    .map_err(|_| io::Error::other("compression worker stopped"))??;
                write_frame(
                    out,
                    0,
                    block.codec,
                    block.raw_len,
                    &block.payload,
                    block.checksum,
                )?;
                entry.stored_size += block.payload.len() as u64;
            }
        }
        Ok(entry)
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Wake workers waiting on either channel before joining on all exit paths.
        self.slots.clear();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_raw_blocks_fit_budget_and_large_blocks_run_serially() {
        assert_eq!(worker_limit(usize::MAX, 65536), 64);
        assert_eq!(worker_limit(64, 4 << 20), 16);
        assert_eq!(worker_limit(64, 256 << 20), 1);
        assert_eq!(worker_limit(1, 65536), 1);
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// LZH Huffman construction from src/zupt_lzh.c, copyright 2025-2026 Cristian Cezar Moisés.
#[derive(Clone, Copy, Default)]
pub(super) struct Code {
    pub bits: u16,
    pub len: u8,
}

#[derive(Clone, Copy)]
struct Node {
    weight: u32,
    index: usize,
}

// The reference heap orders by frequency alone and favors the left child on
// ties. These tie rules affect the code lengths of equally frequent symbols.
fn push(heap: &mut Vec<Node>, node: Node) {
    let mut child = heap.len();
    heap.push(node);
    while child > 0 {
        let parent = (child - 1) / 2;
        if heap[parent].weight <= node.weight {
            break;
        }
        heap[child] = heap[parent];
        child = parent;
    }
    heap[child] = node;
}

fn pop(heap: &mut Vec<Node>) -> Node {
    let root = heap.swap_remove(0);
    let mut pos = 0;
    while 2 * pos + 1 < heap.len() {
        let left = 2 * pos + 1;
        let right = left + 1;
        let child = if right < heap.len() && heap[right].weight < heap[left].weight {
            right
        } else {
            left
        };
        if heap[pos].weight <= heap[child].weight {
            break;
        }
        heap.swap(pos, child);
        pos = child;
    }
    root
}

pub(super) fn codes(freq: &[u32]) -> Vec<Code> {
    let n = freq.len();
    let mut result = vec![Code::default(); n];
    let mut heap = Vec::with_capacity(n);
    for (index, &weight) in freq.iter().enumerate() {
        if weight != 0 {
            push(&mut heap, Node { weight, index });
        }
    }
    if heap.len() <= 1 {
        if let Some(node) = heap.first() {
            result[node.index].len = 1;
        }
        return result;
    }
    let mut children = Vec::with_capacity(heap.len() - 1);
    while heap.len() > 1 {
        let left = pop(&mut heap);
        let right = pop(&mut heap);
        let index = n + children.len();
        children.push([left.index, right.index]);
        push(
            &mut heap,
            Node {
                index,
                weight: left.weight + right.weight,
            },
        );
    }
    let mut depths = vec![0u8; n + children.len()];
    for (i, pair) in children.into_iter().enumerate().rev() {
        for child in pair {
            depths[child] = (depths[n + i] + 1).min(15);
        }
    }
    let mut counts = [0u32; 16];
    for &depth in &depths[..n] {
        if depth != 0 {
            counts[usize::from(depth)] += 1;
        }
    }
    let kraft: u32 = (1..=15).map(|i| counts[i] << (15 - i)).sum();
    if kraft > 1 << 15 {
        for _ in (1 << 15)..kraft {
            let i = (1..15).rev().find(|&i| counts[i] != 0).unwrap();
            counts[i] -= 1;
            counts[i + 1] += 2;
            counts[15] -= 1;
        }
        let mut used: Vec<_> = (0..n).filter(|&i| freq[i] != 0).collect();
        used.sort_unstable_by_key(|&i| (std::cmp::Reverse(freq[i]), i));
        let mut symbols = used.into_iter();
        for (depth, &count) in counts.iter().enumerate().skip(1) {
            for i in symbols.by_ref().take(count as usize) {
                depths[i] = depth as u8;
            }
        }
    }
    let mut next = [0u32; 16];
    for i in 1..=15 {
        next[i] = (next[i - 1] + counts[i - 1]) << 1;
    }
    for (code, &depth) in result.iter_mut().zip(&depths) {
        if depth != 0 {
            let v = &mut next[usize::from(depth)];
            code.bits = (*v as u16).reverse_bits() >> (16 - depth);
            code.len = depth;
            *v += 1;
        }
    }
    result
}

// Runs of zero lengths and runs of nonzero lengths have different controls.
pub(super) fn append_lengths(out: &mut Vec<u8>, codes: &[Code]) {
    let field = out.len();
    out.extend_from_slice(&[0; 2]);
    let mut pos = 0;
    while pos < codes.len() {
        let len = codes[pos].len;
        let limit = if len == 0 { 138 } else { 7 };
        let run = codes[pos..]
            .iter()
            .take(limit)
            .take_while(|c| c.len == len)
            .count();
        match (len, run) {
            (0, 11..) => out.extend_from_slice(&[18, (run - 11) as u8]),
            (0, 3..) => out.extend_from_slice(&[17, (run - 3) as u8]),
            (_, 4..) => out.extend_from_slice(&[len, 16, (run - 4) as u8]),
            _ => out.resize(out.len() + run, len),
        }
        pos += run;
    }
    let size = (out.len() - field - 2) as u16 | 0x8000;
    out[field..field + 2].copy_from_slice(&size.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_limit_redistributes_skewed_frequencies_without_overlapping_codes() {
        // Fibonacci weights yield an unconstrained tree deeper than 15.
        let mut freq = vec![1, 1];
        while freq.len() < 24 {
            let n = freq.len();
            freq.push(freq[n - 1] + freq[n - 2]);
        }
        let codes = codes(&freq);
        let mut occupied = vec![false; 1 << 15];
        for code in codes {
            assert!((1..=15).contains(&code.len));
            for i in (usize::from(code.bits)..occupied.len()).step_by(1 << code.len) {
                assert!(!occupied[i]);
                occupied[i] = true;
            }
        }
        assert!(occupied.iter().all(|&used| used));
    }
}

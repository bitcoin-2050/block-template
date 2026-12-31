// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transactions of a chunk. Nearly every chunk of a mempool is one transaction: it is held in place, for a block
//! takes thousands of chunks while a miner waits.

use std::iter::Chain;
use std::ops::Deref;
use std::sync::Arc;

use crate::mempool::MempoolEntry;

/// The transactions of a [`MiningChunk`](crate::mempool::MiningChunk), parents before children: read them as a slice.
///
/// ```
/// use std::sync::Arc;
/// use bitcoin2050_block_template::{ChunkEntries, MempoolEntry};
///
/// fn txids_of(entries: &ChunkEntries) -> Vec<String> {
///     entries.iter().map(|entry| entry.identifiers.txid.to_string()).collect()
/// }
///
/// let none = ChunkEntries::from(Vec::<Arc<MempoolEntry>>::new());
/// assert!(none.is_empty() && txids_of(&none).is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkEntries(Held);

/// One entry is always held as [`Held::One`]: two equal lists are held alike.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    One(Arc<MempoolEntry>),
    Several(Vec<Arc<MempoolEntry>>),
}

impl From<Arc<MempoolEntry>> for ChunkEntries {
    fn from(entry: Arc<MempoolEntry>) -> ChunkEntries {
        ChunkEntries(Held::One(entry))
    }
}

impl From<Vec<Arc<MempoolEntry>>> for ChunkEntries {
    fn from(mut entries: Vec<Arc<MempoolEntry>>) -> ChunkEntries {
        match (entries.pop(), entries.is_empty()) {
            (Some(only), true) => ChunkEntries(Held::One(only)),
            (Some(last), false) => {
                entries.push(last);
                ChunkEntries(Held::Several(entries))
            }
            (None, _) => ChunkEntries(Held::Several(entries)),
        }
    }
}

impl Deref for ChunkEntries {
    type Target = [Arc<MempoolEntry>];

    fn deref(&self) -> &[Arc<MempoolEntry>] {
        match &self.0 {
            Held::One(entry) => std::slice::from_ref(entry),
            Held::Several(entries) => entries,
        }
    }
}

impl<'entries> IntoIterator for &'entries ChunkEntries {
    type Item = &'entries Arc<MempoolEntry>;
    type IntoIter = std::slice::Iter<'entries, Arc<MempoolEntry>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl IntoIterator for ChunkEntries {
    type Item = Arc<MempoolEntry>;
    type IntoIter = Chain<std::option::IntoIter<Self::Item>, std::vec::IntoIter<Self::Item>>;

    fn into_iter(self) -> Self::IntoIter {
        let (one, several) = match self.0 {
            Held::One(entry) => (Some(entry), Vec::new()),
            Held::Several(entries) => (None, entries),
        };
        one.into_iter().chain(several)
    }
}

/// Fallible lists too, by `collect::<Result<ChunkEntries, _>>()`: what a mempool looks up may be missing.
impl FromIterator<Arc<MempoolEntry>> for ChunkEntries {
    fn from_iter<Entries: IntoIterator<Item = Arc<MempoolEntry>>>(
        entries: Entries,
    ) -> ChunkEntries {
        let mut entries = entries.into_iter();
        let Some(first) = entries.next() else {
            return ChunkEntries(Held::Several(Vec::new()));
        };
        let Some(second) = entries.next() else {
            return ChunkEntries(Held::One(first));
        };
        let mut several = vec![first, second];
        several.extend(entries);
        ChunkEntries(Held::Several(several))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Transaction;

    use super::*;
    use crate::units::{Sats, SigopCost, WeightUnits};

    fn entries(count: u32) -> Vec<Arc<MempoolEntry>> {
        let numbered = (0..count).map(|number| {
            let transaction = Transaction {
                version: 2,
                inputs: Vec::new(),
                outputs: Vec::new(),
                lock_time: number,
            };
            Arc::new(MempoolEntry {
                identifiers: transaction.identifiers(),
                transaction: Arc::new(transaction),
                raw_bytes: Arc::default(),
                fee: Sats::ZERO,
                weight: WeightUnits::ZERO,
                sigop_cost: SigopCost::ZERO,
            })
        });
        numbered.collect()
    }

    /// Whoever reads or takes them finds the same ones in the same order, however many there are.
    #[test]
    fn inverse_the_entries_given_are_those_read_and_taken() {
        for count in 0..5 {
            let given = entries(count);

            let from_a_list = ChunkEntries::from(given.clone());
            let gathered: ChunkEntries = given.iter().cloned().collect();

            assert_eq!(from_a_list, gathered);
            assert_eq!(from_a_list[..], given[..]);
            assert!((&from_a_list).into_iter().eq(&given));
            assert_eq!(gathered.into_iter().collect::<Vec<_>>(), given);
        }
    }

    #[test]
    fn derived_one_entry_alone_is_held_in_place() {
        let given = entries(1);
        let alone = ChunkEntries::from(Arc::clone(&given[0]));

        for held in [
            alone,
            ChunkEntries::from(given.clone()),
            given.into_iter().collect(),
        ] {
            assert!(matches!(held.0, Held::One(_)));
        }
    }
}

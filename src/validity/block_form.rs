// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A block as its rules read it: its height, and each transaction with its identifiers and weight.

use bitcoin2050_consensus::BlockHeight;
use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{
    BlockHeader, Transaction, TransactionEncoding, TransactionIdentifiers,
    compact_size_length_bytes, weight_units_from_sizes,
};

#[cfg(doc)]
use crate::coinbase::WITNESS_RESERVED_VALUE;
use crate::template::BlockTemplate;
use crate::units::{Sats, WeightUnits};

/// The block to check.
pub(super) struct BlockForm<'block> {
    pub(super) header: &'block BlockHeader,
    pub(super) height: BlockHeight,
    /// The first transaction, a coinbase or not.
    pub(super) coinbase: &'block Transaction,
    /// The others, in order.
    pub(super) others: Vec<PlacedTransaction<'block>>,
    /// The script that commits to the witnesses of these very transactions under [`WITNESS_RESERVED_VALUE`], when it was
    /// made here a moment ago; `None` in a block made by anyone.
    pub(super) commitment_made: Option<&'block [u8]>,
}

/// A transaction after the first one.
#[derive(Clone, Copy)]
pub(super) struct PlacedTransaction<'block> {
    pub(super) transaction: &'block Transaction,
    pub(super) identifiers: TransactionIdentifiers,
    pub(super) weight: WeightUnits,
    /// What our own mempool says it pays, and the coinbase claims; `None` in a block made by anyone.
    pub(super) claimed_fee: Option<Sats>,
}

impl<'block> PlacedTransaction<'block> {
    /// What the transaction itself says, whoever gives it.
    fn computed(transaction: &'block Transaction) -> PlacedTransaction<'block> {
        PlacedTransaction {
            transaction,
            identifiers: transaction.identifiers(),
            weight: weight_of(transaction),
            claimed_fee: None,
        }
    }
}

impl<'block> BlockForm<'block> {
    /// The template just assembled here, at the height of the chain: the identifiers and the weights
    /// are those its mempool holds, which made it.
    pub(super) fn just_assembled(template: &'block BlockTemplate) -> BlockForm<'block> {
        let others = template.transactions.iter().map(|entry| PlacedTransaction {
            transaction: &entry.transaction,
            identifiers: entry.identifiers,
            weight: entry.weight,
            claimed_fee: Some(entry.fee),
        });
        BlockForm {
            header: &template.header,
            height: template.height,
            coinbase: &template.coinbase,
            others: others.collect(),
            commitment_made: Some(&template.witness_commitment_script),
        }
    }

    /// A block made by anyone, at `height` of the chain: all the rest is computed from its
    /// transactions.
    pub(super) fn made_by_anyone(
        header: &'block BlockHeader,
        height: BlockHeight,
        coinbase: &'block Transaction,
        others: impl Iterator<Item = &'block Transaction>,
    ) -> BlockForm<'block> {
        BlockForm {
            header,
            height,
            coinbase,
            others: others.map(PlacedTransaction::computed).collect(),
            commitment_made: None,
        }
    }

    /// Every transaction, the first one included.
    pub(super) fn transactions(&self) -> impl Iterator<Item = &'block Transaction> {
        let others = self.others.iter().map(|placed| placed.transaction);
        std::iter::once(self.coinbase).chain(others)
    }

    /// The identifiers of the transactions after the first one.
    pub(super) fn other_identifiers(&self) -> impl Iterator<Item = TransactionIdentifiers> {
        self.others.iter().map(|placed| placed.identifiers)
    }
}

/// The bytes of a block before its transactions, of which `other_count` come after the first one: the
/// header, and their number.
pub(crate) fn header_and_count_bytes(other_count: usize) -> usize {
    let transaction_count = other_count.saturating_add(1);
    let count_bytes =
        u64::try_from(transaction_count).map_or(usize::MAX, compact_size_length_bytes);
    BLOCK_HEADER_SIZE_BYTES.saturating_add(count_bytes)
}

/// The weight of a transaction (BIP141).
pub(super) fn weight_of(transaction: &Transaction) -> WeightUnits {
    WeightUnits::new(weight_units_from_sizes(
        transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness),
        transaction.encoded_size_bytes(TransactionEncoding::WithWitness),
    ))
}

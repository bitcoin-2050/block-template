// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules a block follows before its transactions are connected to the coins of the chain.

use std::borrow::Cow;

use bitcoin2050_consensus::{
    BlockContext, BlockHeight, HeaderContext, UnixTimeSeconds, check_contextual_header,
    starts_with_height,
};
use bitcoin2050_primitives::constants::{MAX_BLOCK_WEIGHT_UNITS, WITNESS_SCALE_FACTOR};
use bitcoin2050_primitives::{Transaction, TransactionEncoding, weight_units_from_sizes};
use bitcoin2050_script::sigops::{MAX_BLOCK_SIGOPS_COST, legacy_sigop_count};
use bitcoin2050_utxo_store::CreationRule;
use bitcoin2050_validation::check::{
    TransactionFault, TransactionRole, WITNESS_COMMITMENT_HEADER, WITNESS_RESERVED_VALUE_BYTES,
    check_transaction,
};

use super::ValidityError;
use super::block_form::{BlockForm, header_and_count_bytes, weight_of};
use crate::chain::TemplateChain;
use crate::coinbase::{
    WITNESS_COMMITMENT_SCRIPT_BYTES, WITNESS_RESERVED_VALUE, commitment_script_of,
};
use crate::selection::{BlockSlot, is_final};

/// The first rules, in the order of nodes: those of the transactions alone, wherever the block stands.
pub(super) fn check_transactions_alone(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    check_base_size(block)?;
    check_single_coinbase(block)?;
    check_each_transaction(block)?;
    check_legacy_sigops(block)
}

/// The next ones, those of its place in the chain, at the clock's `now`: they need no coin.
pub(super) fn check_in_its_place<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    block: &BlockForm<'_>,
    now: UnixTimeSeconds,
) -> Result<(), ValidityError> {
    let header_context = HeaderContext {
        network: chain.network(),
        parent_height: BlockHeight::new(chain.tip().height),
        ancestry: chain,
        current_time: now,
    };
    check_contextual_header(block.header, &header_context).map_err(ValidityError::Header)?;
    check_lock_times(chain, block)?;
    let network = chain.network();
    if block.height >= network.bip34_height() {
        check_coinbase_height(block)?;
    }
    // Before the rule of the commitment, an output that looks like one is an output, and no transaction has a witness.
    if block.height >= network.segwit_height() {
        check_witness_commitment(block)?;
    } else {
        check_no_witness(block)?;
    }
    check_weight(block)
}

/// The size without witnesses, within the limit of the weight once scaled. The number of
/// transactions is then within it too, for each takes more than a byte.
fn check_base_size(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    let mut base_size_bytes = header_and_count_bytes(block.others.len());
    for transaction in block.transactions() {
        let size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
        base_size_bytes = base_size_bytes.saturating_add(size_bytes);
    }
    if weight_units_from_sizes(base_size_bytes, base_size_bytes) > MAX_BLOCK_WEIGHT_UNITS {
        return Err(ValidityError::BlockLength);
    }
    Ok(())
}

/// A coinbase first, and no other.
fn check_single_coinbase(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    if !block.coinbase.is_coinbase() {
        return Err(ValidityError::MissingCoinbase);
    }
    for (position, placed) in (1..).zip(&block.others) {
        if placed.transaction.is_coinbase() {
            return Err(ValidityError::SecondCoinbase { position });
        }
    }
    Ok(())
}

/// Each transaction alone.
fn check_each_transaction(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    let height = block.height.value();
    check_coinbase_alone(block.coinbase, block.height)
        .map_err(|fault| ValidityError::Transaction { position: 0, fault })?;
    for (position, placed) in (1..).zip(&block.others) {
        let role = TransactionRole::Spending;
        check_transaction(placed.transaction, &placed.identifiers, height, role)
            .map_err(|fault| ValidityError::Transaction { position, fault })?;
    }
    Ok(())
}

/// The rules that `coinbase` follows by itself, in the block at `height`: the size of its script, its
/// amounts.
pub(crate) fn check_coinbase_alone(
    coinbase: &Transaction,
    height: BlockHeight,
) -> Result<(), TransactionFault> {
    let role = TransactionRole::Coinbase(CreationRule::MustBeNew);
    check_transaction(coinbase, &coinbase.identifiers(), height.value(), role)?;
    Ok(())
}

fn check_legacy_sigops(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    let mut sigop_count: u64 = 0;
    for transaction in block.transactions() {
        sigop_count = sigop_count.saturating_add(u64::from(legacy_sigop_count(transaction)));
    }
    if sigop_count.saturating_mul(WITNESS_SCALE_FACTOR) > MAX_BLOCK_SIGOPS_COST {
        return Err(ValidityError::LegacySigopCount);
    }
    Ok(())
}

/// The lock time of every transaction, against the height and the median time past of the parent.
fn check_lock_times<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    block: &BlockForm<'_>,
) -> Result<(), ValidityError> {
    let context = BlockContext {
        network: chain.network(),
        height: block.height,
        block_time: UnixTimeSeconds::new(i64::from(block.header.time)),
        parent_median_time_past: chain.median_time_past_at(BlockHeight::new(chain.tip().height)),
    };
    let lock_time_cutoff = context
        .lock_time_cutoff()
        .map_err(|_missing_median| ValidityError::ChainContext)?;
    let slot = BlockSlot {
        height: block.height,
        lock_time_cutoff,
    };
    for (position, transaction) in block.transactions().enumerate() {
        if !is_final(transaction, slot) {
            return Err(ValidityError::NonFinal { position });
        }
    }
    Ok(())
}

fn check_coinbase_height(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    if !starts_with_its_height(block.coinbase, block.height) {
        return Err(ValidityError::CoinbaseHeight);
    }
    Ok(())
}

/// Whether the script of `coinbase` starts with the `height` of its block (BIP34).
pub(crate) fn starts_with_its_height(coinbase: &Transaction, height: BlockHeight) -> bool {
    let input = coinbase.inputs.first();
    let script_sig = input.map_or(&[][..], |input| input.script_sig.as_slice());
    starts_with_height(script_sig, height)
}

/// The last output of the coinbase that looks like a commitment is that of the witnesses; without
/// one, no transaction carries a witness.
fn check_witness_commitment(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    let commitment = block.coinbase.outputs.iter().rev().find(|output| {
        output.script_pubkey.len() >= WITNESS_COMMITMENT_SCRIPT_BYTES
            && output.script_pubkey.starts_with(&WITNESS_COMMITMENT_HEADER)
    });
    let Some(commitment) = commitment else {
        return check_no_witness(block);
    };
    let reserved_value =
        reserved_value_of(block.coinbase).ok_or(ValidityError::WitnessNonceSize)?;
    let made_with_it = block
        .commitment_made
        .filter(|_made| reserved_value == WITNESS_RESERVED_VALUE);
    let expected = match made_with_it {
        Some(made) => Cow::Borrowed(made),
        None => Cow::Owned(commitment_script_of(
            block.other_identifiers(),
            &reserved_value,
        )),
    };
    if !commitment.script_pubkey.starts_with(expected.as_ref()) {
        return Err(ValidityError::WitnessCommitment);
    }
    Ok(())
}

/// The one item of 32 bytes the witness of a coinbase holds.
pub(super) fn reserved_value_of(
    coinbase: &Transaction,
) -> Option<[u8; WITNESS_RESERVED_VALUE_BYTES]> {
    let witness = &coinbase.inputs.first()?.witness;
    // Any other size is refused as a missing value is.
    witness.only_item()?.try_into().ok()
}

fn check_no_witness(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    if block.transactions().any(Transaction::has_witness) {
        return Err(ValidityError::UnexpectedWitness);
    }
    Ok(())
}

fn check_weight(block: &BlockForm<'_>) -> Result<(), ValidityError> {
    let framing_bytes = header_and_count_bytes(block.others.len());
    let framing_weight_units = weight_units_from_sizes(framing_bytes, framing_bytes);
    let mut weight_units = framing_weight_units.saturating_add(weight_of(block.coinbase).value());
    for placed in &block.others {
        weight_units = weight_units.saturating_add(placed.weight.value());
    }
    if weight_units > MAX_BLOCK_WEIGHT_UNITS {
        return Err(ValidityError::Weight);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot, Witness};

    use super::*;
    use crate::coinbase::{build_coinbase, commit_to_witnesses};
    use crate::units::Sats;

    const HEIGHT: BlockHeight = BlockHeight::new(900_000);
    const HEADER: BlockHeader = BlockHeader {
        version: 4,
        previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
        merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
        time: 0,
        bits: 0,
        nonce: 0,
    };

    /// A commitment that no list of transactions gives.
    fn recognizable_commitment() -> Vec<u8> {
        [WITNESS_COMMITMENT_HEADER.as_slice(), &[0xab; 32]].concat()
    }

    fn coinbase_committing_to(commitment: Vec<u8>) -> Transaction {
        let mut coinbase = build_coinbase(HEIGHT, Sats::new(1), &[0x51]);
        commit_to_witnesses(&mut coinbase, commitment);
        coinbase
    }

    fn checked(
        coinbase: &Transaction,
        commitment_made: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        check_witness_commitment(&BlockForm {
            header: &HEADER,
            height: HEIGHT,
            coinbase,
            others: Vec::new(),
            commitment_made,
        })
    }

    /// A template hashes the witnesses of its transactions once: the commitment that it made is the one looked for.
    #[test]
    fn derived_the_commitment_of_a_template_is_not_made_again_to_check_it() {
        let commitment = recognizable_commitment();
        let coinbase = coinbase_committing_to(commitment.clone());

        assert_eq!(checked(&coinbase, Some(&commitment)), Ok(()));
        assert_eq!(
            checked(&coinbase, None),
            Err(ValidityError::WitnessCommitment)
        );
    }

    /// The coinbase must hold that very commitment, and the reserved value it was made under.
    #[test]
    fn breaking_a_coinbase_that_holds_another_commitment_is_refused() {
        let made = recognizable_commitment();
        let other = coinbase_committing_to(commitment_script_of(
            std::iter::empty(),
            &WITNESS_RESERVED_VALUE,
        ));
        let mut other_value = coinbase_committing_to(made.clone());
        other_value.inputs[0].witness = Witness::from_items(vec![vec![1; 32]]);

        for coinbase in [other, other_value] {
            let refused = checked(&coinbase, Some(&made));
            assert_eq!(refused, Err(ValidityError::WitnessCommitment));
        }
    }
}

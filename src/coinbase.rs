// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The coinbase of a template, and the commitment to the witnesses it carries (BIP141).

use std::sync::Arc;

use bitcoin2050_consensus::{BlockHeight, height_push};
use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;
use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionIdentifiers, TransactionInput,
    TransactionOutput, Txid, Witness, Wtxid,
};
use bitcoin2050_validation::check::{
    WITNESS_COMMITMENT_HEADER, WITNESS_RESERVED_VALUE_BYTES, witness_commitment_of,
};

use crate::mempool::MempoolEntry;
use crate::units::Sats;

/// The sequence of the coinbase: not the final one, so that its lock time counts.
pub const COINBASE_SEQUENCE: u32 = 0xffff_fffe;
/// The version of the coinbase.
pub const COINBASE_VERSION: i32 = 2;
/// `OP_0`, added after a height whose push is a single byte: the script of a coinbase has two at
/// the least.
const OP_0: u8 = 0x00;
/// The last height whose push is a single byte.
const LAST_SINGLE_OPCODE_HEIGHT: u32 = 16;
/// The script of the output that commits to the witnesses: its header, then a hash of 32 bytes (BIP141).
pub(crate) const WITNESS_COMMITMENT_SCRIPT_BYTES: usize = 38;
/// What [`commit_to_witnesses`] adds to the weight of a coinbase: an output, with its amount and the length
/// of its script, then a witness of one item, with its marker, its flag and two lengths (BIP141).
pub(crate) const COMMITMENT_WEIGHT_UNITS: u64 = (8 + 1 + WITNESS_COMMITMENT_SCRIPT_BYTES as u64)
    * WITNESS_SCALE_FACTOR
    + (2 + 1 + 1 + WITNESS_RESERVED_VALUE_BYTES as u64);
/// The value the coinbase hides in its witness: 32 zero bytes (BIP141).
pub const WITNESS_RESERVED_VALUE: [u8; WITNESS_RESERVED_VALUE_BYTES] =
    [0; WITNESS_RESERVED_VALUE_BYTES];

/// The coinbase that pays `reward` to `output_script` at `height`, without its commitment. Its lock
/// time is the height before, so that no two coinbases are ever the same.
#[must_use]
pub fn build_coinbase(height: BlockHeight, reward: Sats, output_script: &[u8]) -> Transaction {
    let mut script_sig = height_push(height);
    if height.value() <= LAST_SINGLE_OPCODE_HEIGHT {
        script_sig.push(OP_0);
    }
    let mut coinbase = Transaction {
        version: COINBASE_VERSION,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: COINBASE_SEQUENCE,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: output_script.into(),
        }],
        lock_time: height.value().saturating_sub(1),
    };
    claim(&mut coinbase, reward);
    coinbase
}

/// Writes `reward` in the first output of `coinbase`.
pub(crate) fn claim(coinbase: &mut Transaction, reward: Sats) {
    if let Some(paying) = coinbase.outputs.first_mut() {
        paying.value = SerializedAmount(i64::try_from(reward.value()).unwrap_or(i64::MAX));
    }
}

/// The script of the output that commits to the witnesses of a block: those of `entries`, after a
/// coinbase that counts as zero.
#[must_use]
pub fn witness_commitment_script(entries: &[Arc<MempoolEntry>]) -> Vec<u8> {
    witness_commitment_script_with(entries, &WITNESS_RESERVED_VALUE)
}

/// The same, for a coinbase that hides `reserved_value`: a block made by somebody else may hold any
/// 32 bytes.
#[must_use]
pub fn witness_commitment_script_with(
    entries: &[Arc<MempoolEntry>],
    reserved_value: &[u8; WITNESS_RESERVED_VALUE_BYTES],
) -> Vec<u8> {
    let identifiers = entries.iter().map(|entry| entry.identifiers);
    commitment_script_of(identifiers, reserved_value)
}

/// The same, from the identifiers of the transactions after the coinbase.
pub(crate) fn commitment_script_of(
    other_identifiers: impl Iterator<Item = TransactionIdentifiers>,
    reserved_value: &[u8; WITNESS_RESERVED_VALUE_BYTES],
) -> Vec<u8> {
    let coinbase_identifiers = TransactionIdentifiers {
        txid: Txid::default(),
        wtxid: Wtxid::default(),
    };
    let mut identifiers = vec![coinbase_identifiers];
    identifiers.extend(other_identifiers);
    let commitment = witness_commitment_of(&identifiers, reserved_value);
    let mut script = WITNESS_COMMITMENT_HEADER.to_vec();
    script.extend_from_slice(commitment.as_bytes());
    script
}

/// Adds to the coinbase the output that commits to the witnesses, worth nothing, and the reserved
/// value, as its witness.
pub fn commit_to_witnesses(coinbase: &mut Transaction, commitment_script: Vec<u8>) {
    coinbase.outputs.push(TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: commitment_script.into(),
    });
    if let Some(coinbase_input) = coinbase.inputs.first_mut() {
        coinbase_input.witness = Witness::from_items(vec![WITNESS_RESERVED_VALUE.to_vec()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_the_weight_of_a_commitment_is_what_it_adds() {
        let mut coinbase = build_coinbase(BlockHeight::new(900_000), Sats::new(1), &[0x51]);
        let without_it = coinbase.weight_units();

        commit_to_witnesses(&mut coinbase, witness_commitment_script(&[]));

        assert_eq!(
            coinbase.weight_units() - without_it,
            COMMITMENT_WEIGHT_UNITS
        );
    }
}

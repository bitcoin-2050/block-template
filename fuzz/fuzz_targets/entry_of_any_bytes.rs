// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bytes that a stranger sends as a transaction, with the outputs that it would spend: refused with a reason, or an
//! entry whose values are those of its bytes.
#![no_main]

use bitcoin2050_block_template::MempoolEntry;
use bitcoin2050_primitives::TransactionEncoding;
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_script::SpentOutput;
use libfuzzer_sys::fuzz_target;

/// The most outputs spent that the input describes.
const MOST_SPENT_OUTPUTS: usize = 4;
const AMOUNT_BYTES: usize = 8;

fuzz_target!(|input: &[u8]| {
    let Some((count, mut rest)) = input.split_first() else {
        return;
    };
    let mut spent_outputs = Vec::new();
    for _ in 0..usize::from(*count) % (MOST_SPENT_OUTPUTS + 1) {
        let Some((spent, after)) = spent_output(rest) else {
            return;
        };
        spent_outputs.push(spent);
        rest = after;
    }
    let spent_sats = spent_outputs
        .iter()
        .map(|spent| i128::from(spent.amount_sats))
        .sum();
    match MempoolEntry::from_bytes(rest.to_vec(), &spent_outputs) {
        Ok(entry) => check_entry(&entry, rest, spent_sats),
        Err(refusal) => assert_ne!(refusal.to_string(), ""),
    }
});

/// An amount, the length of a script on one byte, and the script; then what follows them.
fn spent_output(input: &[u8]) -> Option<(SpentOutput, &[u8])> {
    let (amount, rest) = input.split_first_chunk::<AMOUNT_BYTES>()?;
    let (length, rest) = rest.split_first()?;
    let (script_pubkey, rest) = rest.split_at_checked(usize::from(*length))?;
    let spent = SpentOutput {
        amount_sats: u64::from_le_bytes(*amount),
        script_pubkey: script_pubkey.to_vec(),
    };
    Some((spent, rest))
}

fn check_entry(entry: &MempoolEntry, bytes: &[u8], spent_sats: i128) {
    let transaction = &entry.transaction;
    assert_eq!(transaction.encode(TransactionEncoding::WithWitness), bytes);
    assert_eq!(entry.raw_bytes.as_slice(), bytes);
    assert_eq!(entry.identifiers, transaction.identifiers());
    assert_eq!(entry.weight.value(), transaction.weight_units());
    let outputs = transaction.outputs.iter();
    let paid_sats: i128 = outputs.map(|output| i128::from(output.value.0)).sum();
    assert_eq!(i128::from(entry.fee.value()), spent_sats - paid_sats);
    if let Ok(in_the_order) = entry.fee_and_weight() {
        let weight_units = in_the_order.weight_units().unsigned_abs();
        assert!((entry.weight.value()..=MAX_BLOCK_WEIGHT_UNITS).contains(&weight_units));
    }
}

// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A block that a stranger proposes: a valid one, a few of its bytes changed as the input says. It is judged without a
//! panic, with a reason, and in the same way with and without its Merkle root.
#![no_main]
#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "the chain and the valid block are made here: when they cannot be, there is nothing to look for"
)]

#[path = "../../tests/support/mod.rs"]
mod support;

use std::sync::LazyLock;

use bitcoin2050_block_template::ValidityError;
use bitcoin2050_primitives::{Block, TransactionEncoding};
use libfuzzer_sys::fuzz_target;
use support::{COINBASE_VALUE_SATS, FEE_SATS, TestNode, output_of, spend};

/// One change: where, on two bytes, and what is mixed into the byte there.
const CHANGE_BYTES: usize = 3;

/// A chain, and a valid block on it: a parent, its child, and another transaction.
struct Proposed {
    node: TestNode,
    block: Vec<u8>,
}

static PROPOSED: LazyLock<Proposed> = LazyLock::new(|| {
    let mut node = TestNode::with_spendable_coinbases(2);
    let coinbases = node.chain.coinbases.clone();
    let parent = spend(&[coinbases[0]], &[1_000, COINBASE_VALUE_SATS - 2_000]);
    let child = spend(&[output_of(&parent, 1)], &[COINBASE_VALUE_SATS - 9_000]);
    let other = spend(&[coinbases[1]], &[COINBASE_VALUE_SATS - FEE_SATS]);
    for transaction in [parent, child, other] {
        node.offer(&transaction).unwrap();
    }
    let block = node.build().to_block();
    let block = block.encode(TransactionEncoding::WithWitness);
    Proposed { node, block }
});

fuzz_target!(|input: &[u8]| {
    let Proposed { node, block } = &*PROPOSED;
    let mut bytes = block.clone();
    let (changes, _incomplete) = input.as_chunks::<CHANGE_BYTES>();
    for [low, high, mixed] in changes.iter().copied() {
        let place = usize::from(u16::from_le_bytes([low, high])) % bytes.len();
        bytes[place] ^= mixed;
    }
    let Ok(changed) = Block::decode_exact(&bytes) else {
        return;
    };
    let builder = node.builder();
    let whole = builder.check_block(&changed, node.chain.now());
    let without_its_root = builder.check_unfinished_block(&changed, node.chain.now());
    assert!(bytes != *block || whole.is_ok(), "{whole:?}");
    match whole {
        Err(ValidityError::MerkleRoot | ValidityError::RepeatedTransactions) => {}
        whole => assert_eq!(whole, without_its_root),
    }
    if let Err(refusal) = without_its_root {
        assert_ne!(refusal.to_string(), "");
    }
});

// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! From the bytes of a transaction to the block that holds it.

mod support;

use bitcoin2050_block_template::units::WeightUnits;
use bitcoin2050_block_template::{AssemblerOptions, EntryError, MempoolEntry, TemplateContents};
use bitcoin2050_mempool_cluster::{FeeAndWeight, FeeRateError};
use bitcoin2050_primitives::{Block, Hash256, OutPoint, Transaction, TransactionEncoding};
use bitcoin2050_script::SpentOutput;
use support::{COINBASE_VALUE_SATS, FEE_SATS, TestNode, output_of, p2wsh, spend};

/// A transaction as a node gives it.
fn bytes_of(transaction: &Transaction) -> Vec<u8> {
    transaction.encode(TransactionEncoding::WithWitness)
}

/// A spend of the first coinbase of `node`, and what it spends.
fn first_spend(node: &TestNode) -> (Transaction, Vec<SpentOutput>) {
    let transaction = spend(
        &[node.chain.coinbases[0]],
        &[COINBASE_VALUE_SATS - FEE_SATS],
    );
    let spent_outputs = node.spent_outputs(&transaction);
    (transaction, spent_outputs)
}

/// Each value counted by hand, then compared with those that the mempool of the tests makes in its own way.
#[test]
fn passing_an_entry_made_from_bytes_has_every_value_of_a_mempool() {
    /// Version, two counts and the lock time; two inputs without a script; two outputs that pay a P2WSH.
    const BYTES_WITHOUT_WITNESS: u64 = (4 + 1 + 1 + 4) + 2 * (36 + 1 + 4) + 2 * (8 + 1 + 34);
    /// The marker and the flag, then one item of one byte for each input.
    const WITNESS_BYTES: u64 = 2 + 2 * (1 + 1 + 1);
    let mut node = TestNode::with_spendable_coinbases(2);
    let two_inputs = spend(&node.chain.coinbases.clone()[..2], &[7_000_000_000, 5]);
    let spent_outputs = node.spent_outputs(&two_inputs);

    let entry = MempoolEntry::from_bytes(bytes_of(&two_inputs), &spent_outputs).unwrap();

    assert_eq!(entry.fee.value(), 2 * 5_000_000_000 - 7_000_000_005);
    assert_eq!(
        entry.weight.value(),
        4 * BYTES_WITHOUT_WITNESS + WITNESS_BYTES
    );
    assert_eq!(entry.sigop_cost.value(), 0);
    let whole_bytes = Hash256::double_sha256(&entry.raw_bytes);
    assert_eq!(entry.identifiers.wtxid.as_hash(), &whole_bytes);

    let txid = node.offer(&two_inputs).unwrap();
    assert_eq!(entry, *node.mempool.entries[&txid]);
}

#[test]
fn passing_the_block_of_a_template_only_lacks_its_nonce() {
    let mut node = TestNode::with_spendable_coinbases(2);
    let txids = node.offer_independent(2);
    let template = node.build();

    let block = template.to_block();

    let in_the_block: Vec<_> = block.transactions.iter().map(Transaction::txid).collect();
    assert_eq!(in_the_block, [template.coinbase.txid(), txids[1], txids[0]]);
    let judged = node.builder().check_block(&block, node.chain.now());
    assert!(judged.is_ok(), "{judged:?}");
}

/// A coinbase changed in the template changes what the block commits to.
#[test]
fn derived_the_root_follows_the_coinbase_of_the_miner() {
    let node = TestNode::with_spendable_coinbases(1);
    let mut template = node.build();
    let first_root = template.to_block().header.merkle_root;
    template.coinbase.inputs[0].script_sig.extend(b"/my-pool/");

    let block = template.to_block();

    assert_ne!(block.header.merkle_root, first_root);
    assert_eq!(block.header.merkle_root, block.compute_merkle_root().root());
}

#[test]
fn neutral_the_block_of_an_empty_template_changes_nothing_else() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let options = AssemblerOptions {
        contents: TemplateContents::CoinbaseOnly,
        ..AssemblerOptions::DEFAULT
    };
    let template = node.try_build(options).unwrap().template;

    let mut block = template.to_block();

    assert_eq!(block.transactions, std::slice::from_ref(&template.coinbase));
    block.header.merkle_root = template.header.merkle_root;
    assert_eq!(block.header, template.header);
}

#[test]
fn inverse_the_bytes_of_the_block_are_read_back() {
    let mut node = TestNode::with_spendable_coinbases(1);
    node.offer_independent(1);
    let block = node.build().to_block();

    let bytes = block.encode(TransactionEncoding::WithWitness);

    assert_eq!(Block::decode_exact(&bytes), Ok(block));
}

#[test]
fn breaking_bytes_that_do_not_go_with_what_they_spend_are_refused() {
    let node = TestNode::with_spendable_coinbases(1);
    let (transaction, spent_outputs) = first_spend(&node);
    let bytes = bytes_of(&transaction);
    let too_little = SpentOutput {
        amount_sats: 1_000,
        script_pubkey: spent_outputs[0].script_pubkey.clone(),
    };
    let output_sats = COINBASE_VALUE_SATS - FEE_SATS;

    let without_outputs = MempoolEntry::from_bytes(bytes.clone(), &[]).unwrap_err();
    let above = MempoolEntry::from_bytes(bytes.clone(), &[too_little]).unwrap_err();
    let cut = MempoolEntry::from_bytes(bytes[..50].to_vec(), &spent_outputs).unwrap_err();

    assert_eq!(
        without_outputs,
        EntryError::SpentOutputCount {
            inputs: 1,
            spent_outputs: 0
        }
    );
    assert_eq!(
        above.to_string(),
        format!("the transaction pays {output_sats} sat and spends 1000")
    );
    assert!(matches!(cut, EntryError::Bytes(_)), "{cut:?}");
}

/// Whatever its fee, a transaction heavier than a block is in none.
#[test]
fn breaking_a_transaction_heavier_than_a_block_has_no_place_in_the_order() {
    let node = TestNode::with_spendable_coinbases(1);
    let (small, spent_outputs) = first_spend(&node);
    let many_values = vec![1; 25_000];
    let heavy = spend(&[small.inputs[0].previous_output], &many_values);

    let entry = MempoolEntry::from_bytes(bytes_of(&heavy), &spent_outputs).unwrap();

    let weight_units = i64::try_from(entry.weight.value()).unwrap();
    assert_eq!(
        entry.fee_and_weight(),
        Err(FeeRateError::WeightOutOfRange { weight_units })
    );
}

/// A child that spends two outputs of the same parent names it twice, and is still its child once.
#[test]
fn derived_a_parent_named_twice_is_one_parent() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let parent = spend(&[node.chain.coinbases[0]], &[2_000_000_000, 2_000_000_000]);
    let parent_txid = node.offer(&parent).unwrap();
    let both_outputs: [OutPoint; 2] = [output_of(&parent, 0), output_of(&parent, 1)];
    let child = spend(&both_outputs, &[3_999_990_000]);
    let spent_outputs = node.spent_outputs(&child);
    let entry = MempoolEntry::from_bytes(bytes_of(&child), &spent_outputs).unwrap();
    let child_txid = entry.identifiers.txid;

    let graph = &mut node.mempool.graph;
    let fee_and_weight: FeeAndWeight = entry.fee_and_weight().unwrap();
    graph
        .add_transaction(child_txid, fee_and_weight, &[parent_txid, parent_txid])
        .unwrap();

    assert_eq!(graph.children_of(&parent_txid), [child_txid]);
    graph.remove_transactions(&[parent_txid]).unwrap();
    assert_eq!(graph.transaction_count(), 1);
}

/// A light transaction whose script checks many signatures takes the room of a heavy one: in the order
/// of the block, it comes after one that pays a little less and checks none.
#[test]
fn derived_many_signature_checks_weigh_more_than_the_bytes() {
    /// `OP_CHECKMULTISIG` without a count before it: twenty operations in a witness.
    const OP_CHECKMULTISIG: u8 = 0xae;
    const CHECKS: usize = 40;
    let node = TestNode::with_spendable_coinbases(1);
    let (mut transaction, spent_outputs) = first_spend(&node);
    let plain = MempoolEntry::from_bytes(bytes_of(&transaction), &spent_outputs).unwrap();
    let witness_script = vec![OP_CHECKMULTISIG; CHECKS];
    transaction.inputs[0].witness =
        bitcoin2050_primitives::Witness::from_items(vec![witness_script.clone()]);
    let spent = SpentOutput {
        amount_sats: spent_outputs[0].amount_sats,
        script_pubkey: p2wsh(&witness_script),
    };

    let with_checks = MempoolEntry::from_bytes(bytes_of(&transaction), &[spent]).unwrap();

    let weight_in_the_order = |entry: &MempoolEntry| entry.fee_and_weight().unwrap().weight_units();
    let bytes_alone = |entry: &MempoolEntry| i64::try_from(entry.weight.value()).unwrap();
    assert_eq!(weight_in_the_order(&plain), bytes_alone(&plain));
    assert_eq!(with_checks.sigop_cost.value(), 800);
    assert!(bytes_alone(&with_checks) < 1_000);
    assert_eq!(weight_in_the_order(&with_checks), 16_000);
}

/// The script counts in the cost of signatures: the entry reads the outputs spent, not only the bytes.
#[test]
fn derived_the_signature_cost_counts_the_scripts_spent() {
    /// `OP_CHECKSIG`, one operation that counts one in a witness.
    const OP_CHECKSIG: u8 = 0xac;
    let node = TestNode::with_spendable_coinbases(1);
    let (mut transaction, _) = first_spend(&node);
    let witness_script = vec![OP_CHECKSIG];
    transaction.inputs[0].witness =
        bitcoin2050_primitives::Witness::from_items(vec![witness_script.clone()]);
    let spent_with = |script_pubkey: Vec<u8>| {
        let spent = SpentOutput {
            amount_sats: 5_000_000_000,
            script_pubkey,
        };
        MempoolEntry::from_bytes(bytes_of(&transaction), &[spent]).unwrap()
    };

    assert_eq!(spent_with(p2wsh(&witness_script)).sigop_cost.value(), 1);
    assert_eq!(spent_with(vec![support::OP_TRUE]).sigop_cost.value(), 0);
}

/// The limit is that of a block, 4,000,000 units, below that of the order: one unit more has no place in it.
#[test]
fn breaking_the_heaviest_transaction_of_the_order_is_that_of_a_block() {
    let node = TestNode::with_spendable_coinbases(1);
    let (transaction, spent_outputs) = first_spend(&node);
    let mut entry = MempoolEntry::from_bytes(bytes_of(&transaction), &spent_outputs).unwrap();

    entry.weight = WeightUnits::new(4_000_000);
    assert_eq!(entry.fee_and_weight().unwrap().weight_units(), 4_000_000);

    entry.weight = WeightUnits::new(4_000_001);
    let refusal = entry.fee_and_weight().unwrap_err();
    assert_eq!(
        refusal,
        FeeRateError::WeightOutOfRange {
            weight_units: 4_000_001
        }
    );
}

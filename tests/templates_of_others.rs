// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Nothing a template says of itself is believed: each lie is refused, and none hides a broken rule.

mod support;

use std::sync::Arc;

use bitcoin2050_block_template::units::{Sats, SigopCost, WeightUnits};
use bitcoin2050_block_template::{
    BlockTemplate, EntryField, MempoolEntry, ScriptRunCounts, TemplateField, ValidityError,
};
use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds, height_push};
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_primitives::{
    Block, SerializedAmount, Transaction, TransactionOutput, Txid, Witness,
};
use bitcoin2050_script::{InputError, ScriptError};
use bitcoin2050_validation::verify::InputRejection;
use support::{COINBASE_VALUE_SATS, FEE_SATS, TestNode, commit_again, replace_transaction, spend};

/// Regtest halves its subsidy every 150 blocks: this chain is past the first time.
const BLOCKS_PAST_A_HALVING: usize = 60;
/// A height before that, where a coinbase could claim twice as much.
const HEIGHT_BEFORE_THE_HALVING: BlockHeight = BlockHeight::new(100);
const SUBSIDY_BEFORE_THE_HALVING_SATS: i64 = 5_000_000_000;
const OP_CHECKSIG: u8 = 0xac;
/// `OP_2` and 32 bytes: a witness program of a version without rules yet, which any witness spends.
const FUTURE_WITNESS_PROGRAM: [u8; 34] = {
    let mut script_pubkey = [0x07; 34];
    script_pubkey[0] = 0x52;
    script_pubkey[1] = 0x20;
    script_pubkey
};

/// A node with one transaction in its mempool, which has a signature operation in an output, and the
/// template of both.
fn node_and_template() -> (TestNode, BlockTemplate) {
    let mut node = TestNode::with_spendable_coinbases(2);
    let paid_sats = COINBASE_VALUE_SATS - FEE_SATS;
    let mut transaction = spend(&[node.chain.coinbases[0]], &[paid_sats]);
    transaction.outputs.push(TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: vec![OP_CHECKSIG].into(),
    });
    node.offer(&transaction).unwrap();
    let template = node.build();
    (node, template)
}

/// Changes what `template` says of its only transaction.
fn change_entry(template: &mut BlockTemplate, change: impl FnOnce(&mut MempoolEntry)) {
    let mut entry = MempoolEntry::clone(&template.transactions[0]);
    change(&mut entry);
    template.transactions[0] = Arc::new(entry);
}

/// The block of `template`, as mining software proposes it: with its Merkle root.
fn block_of(template: &BlockTemplate) -> Block {
    let mut block = unfinished_block_of(template);
    block.header.merkle_root = block.compute_merkle_root().root();
    block
}

/// The block of `template`, its Merkle root still to make.
fn unfinished_block_of(template: &BlockTemplate) -> Block {
    let mut transactions = vec![template.coinbase.clone()];
    for entry in &template.transactions {
        transactions.push(Transaction::clone(&entry.transaction));
    }
    Block {
        header: template.header,
        transactions,
    }
}

fn check_block(node: &TestNode, block: &Block) -> Result<ScriptRunCounts, ValidityError> {
    node.builder().check_block(block, node.chain.now())
}

/// Asserts that `template` is refused for saying `field` wrongly, and that its block is valid.
fn assert_lie(node: &TestNode, template: &BlockTemplate, expected: &ValidityError) {
    let refusal = node.check(template).unwrap_err();

    assert_eq!(&refusal, expected);
    assert_eq!(refusal.reject_reason(), None);
    assert!(check_block(node, &block_of(template)).is_ok());
}

#[test]
fn passing_an_honest_template_and_its_block_are_valid() {
    let (node, template) = node_and_template();

    let from_the_cache = ScriptRunCounts {
        run: 0,
        from_cache: 1,
    };
    assert_eq!(node.check(&template), Ok(from_the_cache));
    assert_eq!(check_block(&node, &block_of(&template)), Ok(from_the_cache));
}

#[test]
fn neutral_an_unfinished_block_is_judged_without_its_merkle_root() {
    let (node, template) = node_and_template();
    let unfinished = unfinished_block_of(&template);

    let judged = node
        .builder()
        .check_unfinished_block(&unfinished, node.chain.now());

    assert_eq!(judged, check_block(&node, &block_of(&template)));
    assert_eq!(
        check_block(&node, &unfinished),
        Err(ValidityError::MerkleRoot)
    );
}

#[test]
fn breaking_a_merkle_root_of_other_transactions_is_refused_first() {
    let (node, template) = node_and_template();
    let mut block = block_of(&template);
    // Another fault, which would be found after it.
    block.transactions[0].outputs[0].value = SerializedAmount(i64::MAX);

    let refusal = check_block(&node, &block).unwrap_err();

    assert_eq!(refusal, ValidityError::MerkleRoot);
    assert_eq!(refusal.reject_reason().as_deref(), Some("bad-txnmrklroot"));
}

/// Three transactions, and the third again, have the same root (CVE-2012-2459).
#[test]
fn breaking_a_transaction_repeated_under_the_same_merkle_root_is_refused() {
    let (node, template) = node_and_template();
    let mut block = block_of(&template);
    block.transactions.push(block.transactions[1].clone());
    block.header.merkle_root = block.compute_merkle_root().root();
    let root_before = block.header.merkle_root;
    block.transactions.push(block.transactions[2].clone());
    assert_eq!(block.compute_merkle_root().root(), root_before);

    let refusal = check_block(&node, &block).unwrap_err();

    assert_eq!(refusal, ValidityError::RepeatedTransactions);
    let reason = refusal.reject_reason();
    assert_eq!(reason.as_deref(), Some("bad-txns-duplicate"));
}

/// A height of the past, with the subsidy of that time and a coinbase to match.
#[test]
fn breaking_a_height_other_than_the_next_one_is_refused() {
    let node = TestNode::with_spendable_coinbases(BLOCKS_PAST_A_HALVING);
    let mut template = node.build();
    let expected = template.height;
    template.height = HEIGHT_BEFORE_THE_HALVING;
    template.coinbase.inputs[0].script_sig = height_push(HEIGHT_BEFORE_THE_HALVING);
    template.coinbase.lock_time = 0;
    template.coinbase.outputs[0].value = SerializedAmount(SUBSIDY_BEFORE_THE_HALVING_SATS);

    let refusal = node.check(&template);

    let stated = HEIGHT_BEFORE_THE_HALVING;
    assert_eq!(refusal, Err(ValidityError::Height { stated, expected }));
}

/// The witness alone weighs more than a block may; the template says that the whole weighs little.
#[test]
fn breaking_a_false_weight_does_not_hide_a_block_too_heavy() {
    let (mut node, mut template) = node_and_template();
    let spent = node.chain.coinbases[0];
    let coin = node.chain.coins.get_mut(&spent).unwrap();
    coin.script_pubkey = FUTURE_WITNESS_PROGRAM.to_vec().into();
    let witness_bytes = usize::try_from(MAX_BLOCK_WEIGHT_UNITS).unwrap();
    change_entry(&mut template, |entry| {
        let mut heavy = Transaction::clone(&entry.transaction);
        heavy.inputs[0].witness = Witness::from_items(vec![vec![0; witness_bytes]]);
        let stated_weight = entry.weight;
        replace_transaction(entry, heavy);
        entry.weight = stated_weight;
    });
    commit_again(&mut template);

    assert_eq!(node.check(&template), Err(ValidityError::Weight));
}

/// A witness that fails, under the wtxid of the transaction whose scripts the cache has seen pass. The
/// coinbase commits to that wtxid too.
#[test]
fn breaking_a_false_wtxid_does_not_hide_a_script_that_fails() {
    let (node, mut template) = node_and_template();
    change_entry(&mut template, |entry| {
        let mut failing = Transaction::clone(&entry.transaction);
        failing.inputs[0].witness = Witness::from_items(vec![vec![0x52]]);
        entry.transaction = Arc::new(failing);
    });

    assert_eq!(node.check(&template), Err(ValidityError::WitnessCommitment));
    let honest_wtxid = template.transactions[0].identifiers.wtxid;
    change_entry(&mut template, |entry| {
        entry.identifiers = entry.transaction.identifiers();
    });
    commit_again(&mut template);
    change_entry(&mut template, |entry| {
        entry.identifiers.wtxid = honest_wtxid;
    });
    let expected = ValidityError::Scripts {
        position: 1,
        rejection: InputRejection {
            input_index: 0,
            error: InputError::Script(ScriptError::WitnessProgramMismatch),
        },
    };
    assert_eq!(node.check(&template), Err(expected));
}

/// Makes one value of `entry` false, by the least.
fn lie_about_entry(field: EntryField, entry: &mut MempoolEntry) {
    match field {
        EntryField::Identifiers => entry.identifiers.txid = Txid::default(),
        EntryField::Weight => entry.weight = WeightUnits::new(entry.weight.value() - 1),
        EntryField::Fee => entry.fee = Sats::new(entry.fee.value() + 1),
        EntryField::SigopCost => entry.sigop_cost = SigopCost::ZERO,
        EntryField::RawBytes => {
            let mut raw_bytes = Vec::clone(&entry.raw_bytes);
            raw_bytes[0] ^= 0x01;
            entry.raw_bytes = Arc::new(raw_bytes);
        }
    }
}

#[test]
fn breaking_each_false_value_of_a_transaction_is_named() {
    let (node, template) = node_and_template();
    for field in [
        EntryField::Identifiers,
        EntryField::Weight,
        EntryField::Fee,
        EntryField::SigopCost,
        EntryField::RawBytes,
    ] {
        let mut lying = template.clone();
        change_entry(&mut lying, |entry| lie_about_entry(field, entry));

        let expected = ValidityError::WrongEntry { position: 1, field };
        assert_lie(&node, &lying, &expected);
    }
}

/// Makes one value of `template` false, by the least.
fn lie_about_block(field: TemplateField, template: &mut BlockTemplate) {
    match field {
        TemplateField::MinimumTime => {
            let earlier_seconds = template.minimum_time.seconds() - 1;
            template.minimum_time = UnixTimeSeconds::new(earlier_seconds);
        }
        TemplateField::Fees => template.fees = Sats::new(template.fees.value() + 1),
        TemplateField::CoinbaseValue => {
            template.coinbase_value = Sats::new(template.coinbase_value.value() + 1);
        }
        TemplateField::WitnessCommitmentScript => template.witness_commitment_script[10] ^= 0x01,
        TemplateField::SelectionWeight => {
            let transaction_weight_units = template.transactions[0].weight.value();
            template.selection_weight = WeightUnits::new(transaction_weight_units - 1);
        }
        TemplateField::SelectionSigopCost => {
            let transaction_sigop_cost = template.transactions[0].sigop_cost.value();
            template.selection_sigop_cost = SigopCost::new(transaction_sigop_cost - 1);
        }
    }
}

#[test]
fn breaking_each_false_value_of_the_block_is_named() {
    let (node, template) = node_and_template();
    for field in [
        TemplateField::MinimumTime,
        TemplateField::Fees,
        TemplateField::CoinbaseValue,
        TemplateField::WitnessCommitmentScript,
        TemplateField::SelectionWeight,
        TemplateField::SelectionSigopCost,
    ] {
        let mut lying = template.clone();
        lie_about_block(field, &mut lying);

        assert_lie(&node, &lying, &ValidityError::WrongField(field));
    }
}

#[test]
fn breaking_a_block_without_a_coinbase_first_is_refused() {
    let (node, template) = node_and_template();
    let mut empty = block_of(&template);
    let mut coinbase_last = empty.clone();
    empty.transactions.clear();
    coinbase_last.transactions.reverse();
    let cases = [
        (empty, ValidityError::BlockLength, "bad-blk-length"),
        (
            coinbase_last,
            ValidityError::MissingCoinbase,
            "bad-cb-missing",
        ),
    ];
    for (mut block, expected, reason) in cases {
        block.header.merkle_root = block.compute_merkle_root().root();

        let refusal = check_block(&node, &block).unwrap_err();

        assert_eq!(refusal, expected);
        assert_eq!(refusal.reject_reason().as_deref(), Some(reason));
    }
}

/// How much was kept for the coinbase is for whoever made the template to say.
#[test]
fn neutral_more_kept_for_the_coinbase_changes_no_verdict() {
    let (node, mut template) = node_and_template();
    template.selection_weight = WeightUnits::new(MAX_BLOCK_WEIGHT_UNITS);
    template.selection_sigop_cost = SigopCost::new(80_000);

    assert!(node.check(&template).is_ok());
}

/// Nothing kept for the coinbase, down to the sum of the transactions: nobody has to keep room.
#[test]
fn neutral_nothing_kept_for_the_coinbase_changes_no_verdict() {
    let (node, mut template) = node_and_template();
    let transactions = template.transactions.iter();
    let sigop_costs = transactions.map(|entry| entry.sigop_cost.value());
    template.selection_sigop_cost = SigopCost::new(sigop_costs.sum());
    let weights = template
        .transactions
        .iter()
        .map(|entry| entry.weight.value());
    template.selection_weight = WeightUnits::new(weights.sum());

    assert!(node.check(&template).is_ok());
}

/// A block and the honest template of the same block get the same verdict, whatever rule is broken.
#[test]
fn inverse_a_broken_block_is_refused_alike_with_its_template_and_without() {
    let (node, template) = node_and_template();
    let mut claiming = template.clone();
    claiming.coinbase.outputs[0].value.0 += 1;
    let mut without_commitment = template.clone();
    without_commitment.coinbase.outputs.pop();
    let mut older = template;
    older.header.time = 0;
    for broken in [claiming, without_commitment, older] {
        let of_the_template = node.check(&broken).unwrap_err();

        assert_eq!(check_block(&node, &block_of(&broken)), Err(of_the_template));
    }
}

/// The builder takes the values of its own mempool without computing them again; the check, which
/// believes nobody, finds the false one.
#[test]
fn derived_a_mempool_that_lies_is_found_by_the_check_of_its_template() {
    let (mut node, honest) = node_and_template();
    let txid = honest.transactions[0].identifiers.txid;
    let mut entry = MempoolEntry::clone(&node.mempool.entries[&txid]);
    entry.fee = Sats::new(entry.fee.value() - 1);
    node.mempool.entries.insert(txid, Arc::new(entry));

    let template = node.build();

    let field = EntryField::Fee;
    let expected = ValidityError::WrongEntry { position: 1, field };
    assert_eq!(node.check(&template), Err(expected));
}

#[test]
fn derived_a_false_value_is_said_in_words() {
    let height = ValidityError::Height {
        stated: BlockHeight::new(100),
        expected: BlockHeight::new(231),
    };
    let entry = ValidityError::WrongEntry {
        position: 3,
        field: EntryField::Weight,
    };
    let field = ValidityError::WrongField(TemplateField::CoinbaseValue);

    assert_eq!(
        height.to_string(),
        "the template is for height 100, the block after the tip is at 231"
    );
    assert_eq!(
        entry.to_string(),
        "the template gives transaction 3 a weight that is not its own"
    );
    assert_eq!(
        field.to_string(),
        "the coinbase value of the template is not that of its block"
    );
}

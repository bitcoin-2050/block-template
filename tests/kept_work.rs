// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The work of a template without its transactions: the branch of its coinbase, and the short answer that carries it.

mod support;

use bitcoin2050_block_template::AssemblerOptions;
use bitcoin2050_block_template::json::{JsonWriter, hex_string};
use bitcoin2050_block_template::template_json::{
    ChainTemplateFields, KeptTransactions, ResponseContext, write_template_result,
    write_work_result,
};
use bitcoin2050_block_template::versionbits::GbtStatus;
use bitcoin2050_block_template::{BlockTemplate, BuiltTemplate};
use bitcoin2050_primitives::Hash256;
use serde_json::{Value, json};
use support::TestNode;

const WORK_ID: &str = "00000000000000a7";

/// A template of `count` transactions that do not depend on each other.
fn template_of(count: usize) -> BuiltTemplate {
    let mut node = TestNode::with_spendable_coinbases(count.max(1));
    node.offer_independent(count);
    let built = node.try_build(AssemblerOptions::DEFAULT).unwrap();
    assert_eq!(built.template.transactions.len(), count);
    built
}

/// The root of a tree whose first leaf is `leaf`, by the branch beside it.
fn root_by(leaf: Hash256, branch: &[Hash256]) -> Hash256 {
    let mut hash = leaf;
    for beside in branch {
        let both = [hash.as_bytes().as_slice(), beside.as_bytes()].concat();
        hash = Hash256::double_sha256(&both);
    }
    hash
}

fn answers(built: &BuiltTemplate) -> (Value, Value) {
    let status = GbtStatus::default();
    let context = ResponseContext {
        gbt_status: &status,
        client_rules: &["segwit"],
        transactions_updated: 7,
        current_time: 1_300_000_000,
    };
    let kept = KeptTransactions {
        work_id: WORK_ID,
        coinbase_branch: &built.coinbase_branch,
        transaction_count: built.template.transactions.len(),
    };
    let chain = ChainTemplateFields::default();
    let mut whole = JsonWriter::with_capacity(4_096);
    write_template_result(&mut whole, &built.template, &context, chain);
    let mut short = JsonWriter::with_capacity(4_096);
    write_work_result(&mut short, &built.template, &context, chain, kept);
    let read = |json: JsonWriter| serde_json::from_slice(&json.into_bytes()).unwrap();
    (read(whole), read(short))
}

#[test]
fn passing_the_short_answer_gives_the_branch_instead_of_the_transactions() {
    let built = template_of(3);

    let (_whole, short) = answers(&built);

    let branch: Vec<String> = built
        .coinbase_branch
        .iter()
        .map(|hash| hex_string(hash.as_bytes()))
        .collect();
    assert_eq!(branch.len(), 2);
    assert_eq!(short["merklebranch"], json!(branch));
    assert_eq!(short["workid"], json!(WORK_ID));
    assert_eq!(short["transactioncount"], json!(3));
    assert_eq!(short["fees"], json!(built.template.fees.value()));
    assert_eq!(short["mutable"], json!(["time", "submit/coinbase"]));
    assert_eq!(short.get("transactions"), None);
}

/// Another coinbase than the template's has another root, by the same branch.
#[test]
fn breaking_the_branch_does_not_give_the_root_of_another_coinbase() {
    let built = template_of(3);
    let mut other: BlockTemplate = built.template.clone();
    other.coinbase.lock_time ^= 1;

    let root = root_by(
        *built.template.coinbase.txid().as_hash(),
        &built.coinbase_branch,
    );

    assert_ne!(root, *other.to_block().header.merkle_root.as_hash());
}

#[test]
fn neutral_every_other_field_says_the_same_in_both_answers() {
    let (whole, short) = answers(&template_of(2));

    for (name, value) in whole.as_object().unwrap() {
        if name != "transactions" && name != "mutable" {
            assert_eq!(short.get(name), Some(value), "{name}");
        }
    }
}

/// Every shape of tree up to nine leaves: a last hash alone is paired with itself, at any level.
#[test]
fn inverse_the_branch_leads_from_the_coinbase_to_the_root_of_the_block() {
    for count in 0..=8 {
        let built = template_of(count);
        let coinbase_id = *built.template.coinbase.txid().as_hash();

        let root = root_by(coinbase_id, &built.coinbase_branch);

        let block = built.template.to_block();
        assert_eq!(
            root,
            *block.header.merkle_root.as_hash(),
            "{count} transactions"
        );
        assert_eq!(built.coinbase_branch, built.template.coinbase_branch());
    }
}

/// Past the number from which the branch has a thread of its own.
#[test]
fn derived_a_branch_made_beside_the_check_is_the_same_one() {
    let built = template_of(600);

    let coinbase_id = *built.template.coinbase.txid().as_hash();
    let root = root_by(coinbase_id, &built.coinbase_branch);

    assert_eq!(built.coinbase_branch.len(), 10);
    let block = built.template.to_block();
    assert_eq!(root, *block.header.merkle_root.as_hash());
}

// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The answer to `getblocktemplate`, read back by another JSON library.

mod support;

use bitcoin2050_block_template::json::{JsonWriter, hex_string, reversed_hex_string};
use bitcoin2050_block_template::template_json::{
    ChainTemplateFields, ResponseContext, target_hex, write_template_result,
};
use bitcoin2050_block_template::versionbits::{Bip9Deployment, GbtStatus, REGTEST_TEST_DUMMY};
use bitcoin2050_block_template::{BlockTemplate, TemplateChain, versionbits::gbt_status};
use bitcoin2050_consensus::BlockHeight;
use bitcoin2050_primitives::{
    SerializedAmount, Transaction, TransactionEncoding, TransactionOutput, Witness,
};
use serde_json::{Value, json};
use support::{COINBASE_VALUE_SATS, TestNode, output_of, spend};

/// The fields, in the order nodes write them.
const FIELDS: [&str; 21] = [
    "capabilities",
    "version",
    "rules",
    "vbavailable",
    "vbrequired",
    "previousblockhash",
    "transactions",
    "coinbaseaux",
    "coinbasevalue",
    "longpollid",
    "target",
    "mintime",
    "mutable",
    "noncerange",
    "sigoplimit",
    "sizelimit",
    "weightlimit",
    "curtime",
    "bits",
    "height",
    "default_witness_commitment",
];
/// A deployment that a miner must understand.
const REQUIRED_DEPLOYMENT: Bip9Deployment = Bip9Deployment {
    name: "example",
    bit: 3,
    is_gbt_optional_rule: false,
    ..REGTEST_TEST_DUMMY
};

/// A node whose mempool holds a parent and its child, and the template of both.
fn parent_and_child() -> (TestNode, BlockTemplate) {
    let mut node = TestNode::with_spendable_coinbases(1);
    let parent = spend(&[node.chain.coinbases[0]], &[COINBASE_VALUE_SATS - 100]);
    let child = spend(&[output_of(&parent, 0)], &[COINBASE_VALUE_SATS - 1_100]);
    node.offer(&parent).unwrap();
    node.offer(&child).unwrap();
    let template = node.build();
    (node, template)
}

fn text_of(
    template: &BlockTemplate,
    gbt_status: &GbtStatus,
    client_rules: &[&str],
    chain: ChainTemplateFields<'_>,
) -> String {
    text_at(1_300_000_000, template, gbt_status, client_rules, chain)
}

fn text_at(
    current_time: i64,
    template: &BlockTemplate,
    gbt_status: &GbtStatus,
    client_rules: &[&str],
    chain: ChainTemplateFields<'_>,
) -> String {
    let context = ResponseContext {
        gbt_status,
        client_rules,
        transactions_updated: 7,
        current_time,
    };
    let mut json = JsonWriter::with_capacity(4_096);
    write_template_result(&mut json, template, &context, chain);
    String::from_utf8(json.into_bytes()).unwrap()
}

fn plain_text() -> String {
    let (node, template) = parent_and_child();
    let status = gbt_status(&node.chain, BlockHeight::new(node.chain.tip().height)).unwrap();
    let no_field = ChainTemplateFields::default();
    text_of(&template, &status, &["segwit"], no_field)
}

fn value_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn passing_the_answer_is_json_with_every_field_in_order() {
    let text = plain_text();

    let mut positions = Vec::new();
    for field in FIELDS {
        positions.push(text.find(&format!("\"{field}\":")).unwrap());
    }

    assert!(positions.is_sorted());
    assert_eq!(value_of(&text).as_object().unwrap().len(), FIELDS.len());
}

#[test]
fn passing_every_value_is_that_of_the_template() {
    let (node, template) = parent_and_child();
    let status = gbt_status(&node.chain, BlockHeight::new(node.chain.tip().height)).unwrap();
    let no_field = ChainTemplateFields::default();
    let mut value = value_of(&text_of(&template, &status, &["segwit"], no_field));
    let tip = node.chain.tip().block_hash.to_string();

    let commitment = hex_string(&template.witness_commitment_script);
    let expected = json!({
        "capabilities": ["proposal"],
        "version": 0x2000_0000,
        "rules": ["csv", "!segwit", "taproot"],
        "vbavailable": {},
        "vbrequired": 0,
        "previousblockhash": tip,
        "coinbaseaux": {},
        "coinbasevalue": COINBASE_VALUE_SATS + 1_100,
        "longpollid": format!("{tip}7"),
        "target": format!("7fffff{}", "0".repeat(58)),
        "mintime": template.minimum_time.seconds(),
        "mutable": ["time", "transactions", "prevblock"],
        "noncerange": "00000000ffffffff",
        "sigoplimit": 80_000,
        "sizelimit": 4_000_000,
        "weightlimit": 4_000_000,
        "curtime": 1_300_000_000,
        "bits": "207fffff",
        "height": 101,
        "default_witness_commitment": commitment,
    });
    // The transactions have their own tests.
    value.as_object_mut().unwrap().remove("transactions");
    assert_eq!(value, expected);
}

/// A rule the client does not know, and must: its bit is not offered.
#[test]
fn breaking_a_required_rule_the_client_lacks_clears_its_bit() {
    let (_node, mut template) = parent_and_child();
    template.header.version |= REQUIRED_DEPLOYMENT.mask();
    let status = GbtStatus {
        signalling: vec![REQUIRED_DEPLOYMENT],
        ..GbtStatus::default()
    };
    let version_for = |client_rules: &[&str]| {
        let no_field = ChainTemplateFields::default();
        value_of(&text_of(&template, &status, client_rules, no_field))["version"].clone()
    };

    assert_eq!(version_for(&["segwit"]), json!(0x2000_0000));
    assert_eq!(version_for(&["segwit", "example"]), json!(0x2000_0008));
}

/// Locked in, a deployment sets its bit by itself, unless the client lacks a rule it must know.
#[test]
fn derived_a_deployment_locked_in_sets_its_bit_for_who_knows_it() {
    let (_node, mut template) = parent_and_child();
    let status = GbtStatus {
        locked_in: vec![REQUIRED_DEPLOYMENT],
        ..GbtStatus::default()
    };
    let version_for = |offered: &BlockTemplate, client_rules: &[&str]| {
        let no_field = ChainTemplateFields::default();
        value_of(&text_of(offered, &status, client_rules, no_field))["version"].clone()
    };

    assert_eq!(
        version_for(&template, &["segwit", "example"]),
        json!(0x2000_0008)
    );
    assert_eq!(version_for(&template, &["segwit"]), json!(0x2000_0000));
    template.header.version |= REQUIRED_DEPLOYMENT.mask();
    assert_eq!(version_for(&template, &["segwit"]), json!(0x2000_0000));
}

/// The bits a miner may signal, by the name of their rule: `!` before one that it must understand. The
/// active ones are rules.
#[test]
fn derived_each_deployment_is_named_where_its_state_puts_it() {
    let (_node, template) = parent_and_child();
    let named = |name, bit| Bip9Deployment {
        name,
        bit,
        ..REQUIRED_DEPLOYMENT
    };
    let status = GbtStatus {
        signalling: vec![REGTEST_TEST_DUMMY],
        locked_in: vec![named("locked", 4)],
        active: vec![named("active", 5)],
    };
    let no_field = ChainTemplateFields::default();

    let value = value_of(&text_of(&template, &status, &["segwit"], no_field));

    assert_eq!(value["vbavailable"], json!({"testdummy": 28, "!locked": 4}));
    assert_eq!(
        value["rules"],
        json!(["csv", "!segwit", "taproot", "!active"])
    );
}

/// The space is the first character that RFC 8259 leaves as it is.
#[test]
fn neutral_a_space_is_written_as_it_is() {
    let mut writer = JsonWriter::with_capacity(64);
    writer.string("a b\u{1f}");

    assert_eq!(writer.as_bytes(), b"\"a b\\u001f\"");
}

/// Quotes, backslashes and control characters cannot leave a string.
#[test]
fn breaking_a_string_that_would_end_early_is_escaped() {
    let hostile = "a\"b\\c\n\u{1}é";
    let mut writer = JsonWriter::with_capacity(64);
    writer.string(hostile);

    let text = String::from_utf8(writer.into_bytes()).unwrap();

    assert_eq!(text, "\"a\\\"b\\\\c\\u000a\\u0001é\"");
    assert_eq!(value_of(&text), json!(hostile));
}

/// Only a signet names its challenge, and the rule that comes with it.
#[test]
fn neutral_the_fields_of_a_signet_are_absent_elsewhere() {
    let (_node, template) = parent_and_child();
    let status = GbtStatus::default();
    let challenge = [0x51];
    let on_signet = ChainTemplateFields {
        signet_challenge: Some(&challenge),
    };

    let elsewhere = value_of(&text_of(
        &template,
        &status,
        &[],
        ChainTemplateFields::default(),
    ));
    let signet = value_of(&text_of(&template, &status, &[], on_signet));

    assert_eq!(elsewhere.get("signet_challenge"), None);
    assert_eq!(signet["signet_challenge"], json!("51"));
    assert_eq!(
        signet["rules"],
        json!(["csv", "!segwit", "taproot", "!signet"])
    );
    assert_eq!(elsewhere["transactions"], signet["transactions"]);
}

/// Before the height from which a chain allows witnesses, a block is limited by its size, and the rule is not named.
#[test]
fn neutral_a_template_of_before_the_witnesses_has_the_limits_of_a_block_without_them() {
    let (node, template) = parent_and_child();
    let mut before = template.clone();
    before.coinbase.inputs[0].witness = Witness::default();
    let status = gbt_status(&node.chain, BlockHeight::new(node.chain.tip().height)).unwrap();
    let no_field = ChainTemplateFields::default();
    let answer_of = |made: &BlockTemplate| value_of(&text_of(made, &status, &["segwit"], no_field));

    let answer = answer_of(&before);
    let allowed = answer_of(&template);

    assert_eq!(answer["rules"], json!(["csv"]));
    assert_eq!(answer["sigoplimit"], 20_000);
    assert_eq!(answer["sizelimit"], 1_000_000);
    assert_eq!(answer.get("weightlimit"), None);
    for position in 0..2 {
        let counted_once = answer["transactions"][position]["sigops"].as_u64().unwrap();
        let weighed = allowed["transactions"][position]["sigops"]
            .as_u64()
            .unwrap();
        assert_eq!(counted_once * 4, weighed);
    }
    let differing = [
        "rules",
        "sigoplimit",
        "sizelimit",
        "weightlimit",
        "transactions",
    ];
    for field in FIELDS {
        if !differing.contains(&field) {
            assert_eq!(answer[field], allowed[field], "{field}");
        }
    }
}

/// The other way: the bytes of each transaction, read back, are the transaction.
#[test]
fn inverse_each_transaction_reads_back_from_its_bytes() {
    let (_node, template) = parent_and_child();
    let no_field = ChainTemplateFields::default();
    let value = value_of(&text_of(&template, &GbtStatus::default(), &[], no_field));

    for (entry, shown) in template
        .transactions
        .iter()
        .zip(value["transactions"].as_array().unwrap())
    {
        let bytes = from_hex(shown["data"].as_str().unwrap());
        let read_back = Transaction::decode_exact(&bytes).unwrap();
        assert_eq!(&read_back, entry.transaction.as_ref());
        assert_eq!(read_back.encode(TransactionEncoding::WithWitness), bytes);
        assert_eq!(shown["txid"], json!(read_back.txid().to_string()));
        assert_eq!(shown["hash"], json!(read_back.wtxid().to_string()));
        assert_eq!(shown["fee"], json!(entry.fee.value()));
        assert_eq!(shown["weight"], json!(entry.weight.value()));
        assert_eq!(shown["sigops"], json!(0));
    }
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|position| u8::from_str_radix(&text[position..position + 2], 16).unwrap())
        .collect()
}

/// The coinbase is at position 0: the first transaction, which the second spends, at 1.
#[test]
fn derived_a_child_depends_on_the_position_of_its_parent() {
    let value = value_of(&plain_text());

    let transactions = value["transactions"].as_array().unwrap();

    assert_eq!(transactions[0]["depends"], json!([]));
    assert_eq!(transactions[1]["depends"], json!([1]));
}

#[test]
fn derived_the_target_and_the_hashes_read_from_the_most_significant_digit() {
    let of_regtest = format!("7fffff{}", "0".repeat(58));
    let of_the_first_block = format!("00000000ffff{}", "0".repeat(52));

    assert_eq!(target_hex(0x207f_ffff), of_regtest);
    assert_eq!(target_hex(0x1d00_ffff), of_the_first_block);
    assert_eq!(hex_string(&[0x01, 0xab]), "01ab");
    assert_eq!(reversed_hex_string(&[0x01, 0xab]), "ab01");
}

/// A pool that keeps some of the transactions adds these costs up: a zero for each makes a block over the limit.
#[test]
fn derived_the_cost_of_the_signatures_of_a_transaction_is_given() {
    /// `OP_CHECKSIG` in an output: one operation, that costs four outside the witnesses (BIP141).
    const OP_CHECKSIG: u8 = 0xac;
    let mut node = TestNode::with_spendable_coinbases(1);
    let mut transaction = spend(&[node.chain.coinbases[0]], &[COINBASE_VALUE_SATS - 1_000]);
    transaction.outputs.push(TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: vec![OP_CHECKSIG; 3].into(),
    });
    node.offer(&transaction).unwrap();
    let no_field = ChainTemplateFields::default();

    let value = value_of(&text_of(
        &node.build(),
        &GbtStatus::default(),
        &[],
        no_field,
    ));

    assert_eq!(value["transactions"][0]["sigops"], json!(12));
}

/// The target is that of the template, in the difficulty of the first block of mainnet as in that of regtest.
#[test]
fn derived_the_target_follows_the_bits_of_the_header() {
    let (_node, mut template) = parent_and_child();
    template.header.bits = 0x1d00_ffff;
    let no_field = ChainTemplateFields::default();

    let value = value_of(&text_of(&template, &GbtStatus::default(), &[], no_field));

    assert_eq!(value["bits"], json!("1d00ffff"));
    let of_the_first_block = format!("00000000ffff{}", "0".repeat(52));
    assert_eq!(value["target"], json!(of_the_first_block));
}

/// A node whose clock is late: the time offered is the earliest that nodes accept, and never the one before.
#[test]
fn breaking_a_late_clock_never_offers_a_time_before_the_earliest() {
    let (_node, template) = parent_and_child();
    let earliest = template.minimum_time.seconds();
    let offered_at = |current_time| {
        let no_field = ChainTemplateFields::default();
        let status = GbtStatus::default();
        value_of(&text_at(current_time, &template, &status, &[], no_field))["curtime"].clone()
    };

    assert_eq!(offered_at(earliest - 7_000), json!(earliest));
    assert_eq!(offered_at(earliest - 1), json!(earliest));
    assert_eq!(offered_at(earliest), json!(earliest));
    assert_eq!(offered_at(earliest + 1), json!(earliest + 1));
}

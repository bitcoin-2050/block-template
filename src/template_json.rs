// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The answer to `getblocktemplate` (BIP22, BIP23, BIP145), as mining software reads it.

use std::collections::HashMap;

use bitcoin2050_consensus::decode_compact;
use bitcoin2050_primitives::constants::{MAX_BLOCK_WEIGHT_UNITS, WITNESS_SCALE_FACTOR};
use bitcoin2050_primitives::{Hash256, Txid};
use bitcoin2050_script::sigops::MAX_BLOCK_SIGOPS_COST;

use crate::json::{JsonWriter, hex_string, reversed_hex_string};
use crate::template::BlockTemplate;
use crate::versionbits::{Bip9Deployment, GbtStatus};

/// The size of a block has no limit of its own: this one is that of its weight.
const SIZE_LIMIT_BYTES: u64 = MAX_BLOCK_WEIGHT_UNITS;
/// The rules every template names: those in force since segwit and taproot.
const BASE_RULES: [&str; 3] = ["csv", "!segwit", "taproot"];
/// The one that is left before the height from which a chain allows witnesses.
const RULES_BEFORE_WITNESSES: [&str; 1] = ["csv"];
/// What a miner may change.
const MUTABLE_FIELDS: [&str; 3] = ["time", "transactions", "prevblock"];
/// What a miner may change of a template whose transactions the server keeps, and how it gives the block back: its header
/// and its coinbase alone (BIP23, "Submission Abbreviation").
const MUTABLE_FIELDS_OF_KEPT_WORK: [&str; 2] = ["time", "submit/coinbase"];
/// The nonces to try: all of them.
const NONCE_RANGE: &str = "00000000ffffffff";

/// What the response needs besides the template.
#[derive(Debug, Clone, Copy)]
pub struct ResponseContext<'status> {
    /// The deployments' states for the template.
    pub gbt_status: &'status GbtStatus,
    /// The rules the client named (`"segwit"` at least, checked before).
    pub client_rules: &'status [&'status str],
    /// The mempool's update counter when the template was made, for `longpollid`.
    pub transactions_updated: u64,
    /// `curtime`: the time of the header, `template.header.time`, or a later one. Where a late block is
    /// easier to mine (testnets), the bits of the header go with its time: change both together. A time
    /// before [`BlockTemplate::minimum_time`], which nodes refuse, is written as that one.
    pub current_time: i64,
}

/// What some chains add to every template.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainTemplateFields<'chain> {
    /// The signet's challenge (BIP325): the rule `!signet` and the field
    /// `signet_challenge`, on a signet only.
    pub signet_challenge: Option<&'chain [u8]>,
}

/// Whether the block of a template may hold witnesses (BIP141).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Witnesses {
    /// It may, as every block of the public chains made today.
    Allowed,
    /// The chain allows them from a later height on: the block is limited by its size, and by the operations of its signatures counted once.
    NotYet,
}

impl Witnesses {
    /// As the coinbase of `template` says: it has a witness for what it commits to as soon as the chain allows one.
    fn taken_by(template: &BlockTemplate) -> Witnesses {
        let coinbase_input = template.coinbase.inputs.first();
        match coinbase_input.and_then(|input| input.witness.items().next()) {
            Some(_) => Witnesses::Allowed,
            None => Witnesses::NotYet,
        }
    }

    /// A limit counted in weight, as it holds for the block.
    fn limit_of(self, limit_in_weight: u64) -> u64 {
        match self {
            Witnesses::Allowed => limit_in_weight,
            Witnesses::NotYet => limit_in_weight / WITNESS_SCALE_FACTOR,
        }
    }
}

/// The transactions of a template that the server keeps until its block comes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptTransactions<'work> {
    /// What the block must name when it comes back (`workid`, BIP22).
    pub work_id: &'work str,
    /// What links the coinbase to the Merkle root ([`BlockTemplate::coinbase_branch`]).
    pub coinbase_branch: &'work [Hash256],
    /// How many they are, the coinbase apart. Said here, so that the template written need not hold them.
    pub transaction_count: usize,
}

/// How a template tells of its transactions.
#[derive(Debug, Clone, Copy)]
enum TransactionsShown<'work> {
    /// Each one, with its bytes.
    Listed,
    /// What a miner hashes of them, and no more.
    Kept(KeptTransactions<'work>),
}

/// The name of the signet's rule, which a miner must understand (`!signet`).
const SIGNET_RULE: &str = "!signet";

/// Writes the `getblocktemplate` result object for `template`, with what `chain` adds.
pub fn write_template_result(
    json: &mut JsonWriter,
    template: &BlockTemplate,
    context: &ResponseContext<'_>,
    chain: ChainTemplateFields<'_>,
) {
    write_result(json, template, context, chain, TransactionsShown::Listed);
}

/// The same in about a kilobyte, for a miner who does not look at the transactions: `merklebranch` instead of them, each
/// hash in the order the tree is hashed in, with `transactioncount` and `fees`. The server keeps the transactions, and the
/// block comes back by its header and its coinbase, under the `workid` of `kept`.
pub fn write_work_result(
    json: &mut JsonWriter,
    template: &BlockTemplate,
    context: &ResponseContext<'_>,
    chain: ChainTemplateFields<'_>,
    kept: KeptTransactions<'_>,
) {
    let shown = TransactionsShown::Kept(kept);
    write_result(json, template, context, chain, shown);
}

fn write_result(
    json: &mut JsonWriter,
    template: &BlockTemplate,
    context: &ResponseContext<'_>,
    chain: ChainTemplateFields<'_>,
    shown: TransactionsShown<'_>,
) {
    json.begin_object();
    json.key("capabilities");
    json.string_array(&["proposal"]);
    json.key("version");
    json.signed(i64::from(response_version(
        template.header.version,
        context,
    )));
    json.key("rules");
    write_rules(json, context, chain, Witnesses::taken_by(template));
    json.key("vbavailable");
    write_available_bits(json, context.gbt_status);
    json.key("vbrequired");
    json.unsigned(0);
    json.key("previousblockhash");
    json.reversed_hex(template.header.previous_block_hash.as_hash().as_bytes());
    match shown {
        TransactionsShown::Listed => {
            json.key("transactions");
            write_transactions(json, template);
        }
        TransactionsShown::Kept(kept) => write_kept_transactions(json, template, kept),
    }
    json.key("coinbaseaux");
    json.begin_object();
    json.end_object();
    write_coinbase_and_limits(json, template, context, chain, shown);
    json.end_object();
}

/// The version after the rules of the client: a required rule the client lacks clears its bit, a
/// deployment locked in sets its own.
fn response_version(version: i32, context: &ResponseContext<'_>) -> i32 {
    let mut response_version = version;
    for deployment in &context.gbt_status.signalling {
        if !is_rule_supported(deployment, context.client_rules) {
            response_version &= !deployment.mask();
        }
    }
    for deployment in &context.gbt_status.locked_in {
        response_version |= deployment.mask();
        if !is_rule_supported(deployment, context.client_rules) {
            response_version &= !deployment.mask();
        }
    }
    response_version
}

fn is_rule_supported(deployment: &Bip9Deployment, client_rules: &[&str]) -> bool {
    deployment.is_gbt_optional_rule || client_rules.contains(&deployment.name)
}

/// The name of a deployment as a rule, `!` first when a client must understand it.
fn rule_name(deployment: &Bip9Deployment) -> String {
    if deployment.is_gbt_optional_rule {
        deployment.name.to_owned()
    } else {
        format!("!{}", deployment.name)
    }
}

fn write_rules(
    json: &mut JsonWriter,
    context: &ResponseContext<'_>,
    chain: ChainTemplateFields<'_>,
    witnesses: Witnesses,
) {
    json.begin_array();
    let base_rules: &[&str] = match witnesses {
        Witnesses::Allowed => &BASE_RULES,
        Witnesses::NotYet => &RULES_BEFORE_WITNESSES,
    };
    for rule in base_rules {
        json.string(rule);
    }
    if chain.signet_challenge.is_some() {
        json.string(SIGNET_RULE);
    }
    for deployment in &context.gbt_status.active {
        json.string(&rule_name(deployment));
    }
    json.end_array();
}

fn write_available_bits(json: &mut JsonWriter, gbt_status: &GbtStatus) {
    json.begin_object();
    for deployment in gbt_status.signalling.iter().chain(&gbt_status.locked_in) {
        json.key(&rule_name(deployment));
        json.unsigned(u64::from(deployment.bit));
    }
    json.end_object();
}

/// Each transaction after the coinbase: its bytes, its ids, the places of its parents in the
/// template (the coinbase at 0), its fee, the cost of its signature operations and its weight.
fn write_transactions(json: &mut JsonWriter, template: &BlockTemplate) {
    let witnesses = Witnesses::taken_by(template);
    let mut positions: HashMap<Txid, u64> = HashMap::with_capacity(template.transactions.len());
    json.begin_array();
    for (position, entry) in (1_u64..).zip(&template.transactions) {
        json.begin_object();
        json.key("data");
        json.hex(&entry.raw_bytes);
        json.key("txid");
        json.reversed_hex(entry.identifiers.txid.as_hash().as_bytes());
        json.key("hash");
        json.reversed_hex(entry.identifiers.wtxid.as_hash().as_bytes());
        json.key("depends");
        json.begin_array();
        for input in &entry.transaction.inputs {
            if let Some(parent_position) = positions.get(&input.previous_output.txid) {
                json.unsigned(*parent_position);
            }
        }
        json.end_array();
        json.key("fee");
        json.unsigned(entry.fee.value());
        json.key("sigops");
        json.unsigned(witnesses.limit_of(entry.sigop_cost.value()));
        json.key("weight");
        json.unsigned(entry.weight.value());
        json.end_object();
        positions.insert(entry.identifiers.txid, position);
    }
    json.end_array();
}

fn write_kept_transactions(
    json: &mut JsonWriter,
    template: &BlockTemplate,
    kept: KeptTransactions<'_>,
) {
    json.key("workid");
    json.string(kept.work_id);
    json.key("merklebranch");
    json.begin_array();
    for hash in kept.coinbase_branch {
        json.hex(hash.as_bytes());
    }
    json.end_array();
    json.key("transactioncount");
    json.unsigned(u64::try_from(kept.transaction_count).unwrap_or(u64::MAX));
    json.key("fees");
    json.unsigned(template.fees.value());
}

fn write_coinbase_and_limits(
    json: &mut JsonWriter,
    template: &BlockTemplate,
    context: &ResponseContext<'_>,
    chain: ChainTemplateFields<'_>,
    shown: TransactionsShown<'_>,
) {
    let witnesses = Witnesses::taken_by(template);
    json.key("coinbasevalue");
    json.unsigned(template.coinbase_value.value());
    json.key("longpollid");
    let tip_hex = reversed_hex_string(template.header.previous_block_hash.as_hash().as_bytes());
    json.string(&format!("{tip_hex}{}", context.transactions_updated));
    json.key("target");
    json.string(&target_hex(template.header.bits));
    json.key("mintime");
    json.signed(template.minimum_time.seconds());
    json.key("mutable");
    json.string_array(match shown {
        TransactionsShown::Listed => &MUTABLE_FIELDS,
        TransactionsShown::Kept(_) => &MUTABLE_FIELDS_OF_KEPT_WORK,
    });
    json.key("noncerange");
    json.string(NONCE_RANGE);
    json.key("sigoplimit");
    json.unsigned(witnesses.limit_of(MAX_BLOCK_SIGOPS_COST));
    json.key("sizelimit");
    json.unsigned(witnesses.limit_of(SIZE_LIMIT_BYTES));
    if witnesses == Witnesses::Allowed {
        json.key("weightlimit");
        json.unsigned(MAX_BLOCK_WEIGHT_UNITS);
    }
    json.key("curtime");
    let minimum_time = template.minimum_time.seconds();
    json.signed(context.current_time.max(minimum_time));
    json.key("bits");
    json.string(&format!("{:08x}", template.header.bits));
    json.key("height");
    json.unsigned(u64::from(template.height.value()));
    if let Some(challenge) = chain.signet_challenge {
        json.key("signet_challenge");
        json.hex(challenge);
    }
    json.key("default_witness_commitment");
    json.hex(&template.witness_commitment_script);
}

/// The target of `bits`: 64 hexadecimal digits, the most significant first.
#[must_use]
pub fn target_hex(bits: u32) -> String {
    let target = decode_compact(bits).value;
    hex_string(&target.to_big_endian_bytes())
}

// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a template takes, in what order, what it pays, and what shuts a transaction out.

mod support;

use std::sync::Arc;

use bitcoin2050_block_template::coinbase::{COINBASE_SEQUENCE, build_coinbase};
use bitcoin2050_block_template::selection::{BlockSlot, select_transactions};
use bitcoin2050_block_template::template::next_block_slot;
use bitcoin2050_block_template::units::{Sats, SigopCost, WeightUnits};
use bitcoin2050_block_template::{
    AssemblerOptions, EntryField, MempoolEntry, MissingEntry, TemplateContents, TemplateError,
    TemplateRequest, ValidityError,
};
use bitcoin2050_consensus::{BlockHeight, NetworkParameters, UnixTimeSeconds};
use bitcoin2050_primitives::{Hash256, SerializedAmount, Transaction, TransactionOutput};
use support::{
    COINBASE_VALUE_SATS, FEE_SATS, SUBSIDY_SATS, TestChain, TestNode, output_of, spend,
    template_txids,
};

/// Below the height, and not the final sequence: the lock time counts.
const LOCK_TIME_SEQUENCE: u32 = 0xffff_fffe;

#[test]
fn passing_a_template_takes_every_transaction_by_fee_rate_and_pays_their_fees() {
    let mut node = TestNode::with_spendable_coinbases(3);
    let txids = node.offer_independent(3);

    let template = node.build();

    assert_eq!(
        template_txids(&template),
        vec![txids[2], txids[1], txids[0]]
    );
    assert_eq!(template.fees, Sats::new(6_000));
    assert_eq!(template.coinbase_value, Sats::new(SUBSIDY_SATS + 6_000));
    assert_eq!(template.height.value(), 103);
}

#[test]
fn passing_a_coinbase_only_template_holds_no_transaction() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let options = AssemblerOptions {
        contents: TemplateContents::CoinbaseOnly,
        ..AssemblerOptions::DEFAULT
    };

    let template = node.try_build(options).unwrap().template;

    assert_eq!(template.transactions.len(), 0);
    assert_eq!(template.coinbase_value, Sats::new(SUBSIDY_SATS));
}

/// The rate of each chunk comes with the template, for whoever estimates fees.
#[test]
fn passing_the_rate_of_each_chunk_taken_is_given_in_order() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);

    let built = node.try_build(AssemblerOptions::DEFAULT).unwrap();

    let fees: Vec<i64> = built
        .chunk_fee_rates
        .iter()
        .map(|fee_rate| fee_rate.fee_sats)
        .collect();
    assert_eq!(fees, vec![2_000, 1_000]);
    assert_eq!(built.chunk_fee_rates[0].virtual_size_vbytes, 96);
}

/// A chunk that does not fit shuts out the rest of its cluster, even a later chunk that would fit; a
/// chunk of another cluster is still taken.
#[test]
fn breaking_a_chunk_too_heavy_for_the_block_shuts_out_the_rest_of_its_cluster() {
    let mut node = TestNode::with_spendable_coinbases(2);
    let heavy_outputs = vec![(COINBASE_VALUE_SATS - 100_000) / 20; 20];
    let heavy_parent = spend(&[node.chain.coinbases[0]], &heavy_outputs);
    let light_child = spend(&[output_of(&heavy_parent, 0)], &[heavy_outputs[0] - 200]);
    let unrelated = spend(&[node.chain.coinbases[1]], &[COINBASE_VALUE_SATS - 5_000]);
    node.offer(&heavy_parent).unwrap();
    node.offer(&light_child).unwrap();
    let unrelated_txid = node.offer(&unrelated).unwrap();
    let options = AssemblerOptions {
        max_weight: WeightUnits::new(8_000 + 1_000),
        ..AssemblerOptions::DEFAULT
    };

    let template = node.try_build(options).unwrap().template;

    assert_eq!(template_txids(&template), vec![unrelated_txid]);
}

/// The block stays strictly below its limit: a transaction that would reach it waits.
#[test]
fn breaking_a_transaction_that_reaches_the_limit_exactly_waits() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let txid = node.offer_independent(1)[0];
    let weight_units = node.mempool.entries[&txid].weight.value();
    let with_limit = |max_weight_units| AssemblerOptions {
        max_weight: WeightUnits::new(max_weight_units),
        ..AssemblerOptions::DEFAULT
    };

    let at_the_limit = node.try_build(with_limit(8_000 + weight_units)).unwrap();
    let below_it = node.try_build(with_limit(8_001 + weight_units)).unwrap();

    assert_eq!(at_the_limit.template.transactions.len(), 0);
    assert_eq!(template_txids(&below_it.template), vec![txid]);
}

/// A lock time at the height of the block has not passed; at the height before, it has.
#[test]
fn breaking_a_transaction_locked_until_the_next_block_waits() {
    let mut node = TestNode::with_spendable_coinbases(2);
    let next_height = node.chain.tip_height() + 1;
    let mut locked = spend(
        &[node.chain.coinbases[0]],
        &[COINBASE_VALUE_SATS - FEE_SATS],
    );
    locked.inputs[0].sequence = LOCK_TIME_SEQUENCE;
    locked.lock_time = next_height;
    let mut unlocked = spend(
        &[node.chain.coinbases[1]],
        &[COINBASE_VALUE_SATS - FEE_SATS],
    );
    unlocked.inputs[0].sequence = LOCK_TIME_SEQUENCE;
    unlocked.lock_time = next_height - 1;
    node.offer(&locked).unwrap();
    let unlocked_txid = node.offer(&unlocked).unwrap();

    let template = node.build();

    assert_eq!(template_txids(&template), vec![unlocked_txid]);
}

#[test]
fn breaking_a_mempool_that_lost_a_transaction_of_its_graph_is_refused() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let txid = node.offer_independent(1)[0];
    node.mempool.entries.clear();

    let refusal = node.try_build(AssemblerOptions::DEFAULT).unwrap_err();

    let missing = MissingEntry { txid };
    assert_eq!(refusal, TemplateError::InconsistentMempool(missing));
    assert_eq!(
        refusal.to_string(),
        format!("the mempool does not hold {txid}")
    );
}

/// The transaction at fault is named, wherever it stands among those chosen: without it the template is made.
#[test]
fn inverse_without_the_transaction_refused_the_template_is_made() {
    /// Between the fees of the first two of the others: neither the first one taken, nor the last.
    const BETWEEN_TWO_OTHERS_SATS: u64 = 1_500;
    let mut node = TestNode::with_spendable_coinbases(4);
    let mut valid = node.offer_independent(3);
    let mut unknown = node.chain.coinbases[3];
    unknown.output_index = 7;
    let at_fault = node.offer_unchecked(
        &spend(&[unknown], &[1_000]),
        Sats::new(BETWEEN_TWO_OTHERS_SATS),
    );
    let TemplateError::Invalid(refusal) = node.try_build(AssemblerOptions::DEFAULT).unwrap_err()
    else {
        panic!("another refusal");
    };

    let refused = node.refused_transaction(&refusal);
    node.mempool.graph.remove_transactions(&[at_fault]).unwrap();
    let template = node.build();

    assert_eq!(refused, Some(at_fault));
    let mut taken = template_txids(&template);
    taken.sort_unstable();
    valid.sort_unstable();
    assert_eq!(taken, valid);
}

/// A fault of the block, or of its coinbase, names no transaction of the mempool.
#[test]
fn neutral_a_fault_of_the_block_names_no_transaction() {
    let mut node = TestNode::with_spendable_coinbases(1);
    node.offer_independent(1);

    let of_the_block = node.refused_transaction(&ValidityError::Weight);
    let of_the_coinbase = node.refused_transaction(&ValidityError::NonFinal { position: 0 });
    let past_the_last = node.refused_transaction(&ValidityError::NonFinal { position: 2 });

    assert_eq!(of_the_block, None);
    assert_eq!(of_the_coinbase, None);
    assert_eq!(past_the_last, None);
}

/// A transaction that should never have entered the mempool: the template is refused, not given.
#[test]
fn breaking_a_mempool_with_an_invalid_transaction_gives_no_template() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let mut unknown = node.chain.coinbases[0];
    unknown.output_index = 7;
    node.offer_unchecked(&spend(&[unknown], &[1_000]), Sats::new(5_000));

    let refusal = node.try_build(AssemblerOptions::DEFAULT).unwrap_err();

    let missing = ValidityError::MissingInput {
        position: 1,
        outpoint: unknown,
    };
    assert_eq!(refusal, TemplateError::Invalid(missing));
}

#[test]
fn neutral_a_minimum_fee_rate_above_every_chunk_takes_nothing_and_changes_nothing() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let options = AssemblerOptions {
        min_fee_rate_sats_per_kilo_vbyte: 1_000_000,
        ..AssemblerOptions::DEFAULT
    };

    let template = node.try_build(options).unwrap().template;

    assert_eq!(template.transactions.len(), 0);
    assert_eq!(node.mempool.entries.len(), 2);
    assert_eq!(node.build().transactions.len(), 2);
}

#[test]
fn neutral_no_mempool_at_all_gives_the_template_of_an_empty_one() {
    let node = TestNode::with_spendable_coinbases(1);
    let slot = next_block_slot(&node.chain).unwrap();

    let without = select_transactions(
        &None::<&support::TestMempool>,
        &AssemblerOptions::DEFAULT,
        slot,
    );
    let empty = select_transactions(&node.mempool, &AssemblerOptions::DEFAULT, slot);

    assert_eq!(without, empty);
}

/// The transactions of a template, mined and gone from the mempool, are not in the next one.
#[test]
fn inverse_mining_a_template_empties_the_next_one() {
    let mut node = TestNode::with_spendable_coinbases(3);
    node.offer_independent(3);
    let template = node.build();
    let mined: Vec<Transaction> = template
        .transactions
        .iter()
        .map(|entry| Transaction::clone(&entry.transaction))
        .collect();
    node.chain.mine(&mined);
    node.mempool
        .graph
        .remove_transactions(&template_txids(&template))
        .unwrap();

    let next = node.build();

    assert_eq!(next.transactions.len(), 0);
    assert_eq!(next.height.value(), template.height.value() + 1);
}

fn request_on(node: &TestNode) -> TemplateRequest<'static> {
    TemplateRequest {
        now: node.chain.now(),
        coinbase_output_script: &[support::OP_TRUE],
        options: AssemblerOptions::DEFAULT,
    }
}

/// A node gives its mempool back once the transactions are chosen: what becomes of it meanwhile changes nothing, and the
/// template is the one made in one go.
#[test]
fn inverse_a_template_of_transactions_chosen_before_is_the_one_made_at_once() {
    let mut node = TestNode::with_spendable_coinbases(3);
    let txids = node.offer_independent(3);
    let request = request_on(&node);
    let at_once = node.build();

    let chosen = node.builder().choose(&node.mempool, &request).unwrap();
    node.mempool.graph.remove_transactions(&txids).unwrap();
    node.mempool.entries.clear();
    let built = node.builder().build_from(chosen, request.now).unwrap();

    assert_eq!(built.template, at_once);
    assert_eq!(built.coinbase_branch, at_once.coinbase_branch());
    assert_eq!(built.scripts.from_cache, 3);
}

/// A block came between the two: what was chosen for the height of that block is no template on it.
#[test]
fn breaking_transactions_chosen_on_another_tip_give_no_template() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let request = request_on(&node);
    let chosen = node.builder().choose(&node.mempool, &request).unwrap();
    assert_eq!(chosen.transactions().len(), 2);

    node.chain.mine(&[]);
    let refusal = node.builder().build_from(chosen, node.chain.now());

    let expected = TemplateError::Invalid(ValidityError::NotOnTip);
    assert_eq!(refusal.unwrap_err(), expected);
}

/// `testdummy` (bit 28) starts with the second period of regtest: at height 144 the template signals
/// it, before it does not.
#[test]
fn derived_the_version_signals_a_deployment_from_the_period_it_starts_in() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let before = node.build();
    while node.chain.tip_height() < 143 {
        node.chain.mine(&[]);
    }

    let started = node.build();

    assert_eq!(before.header.version, 0x2000_0000);
    assert_eq!(started.height.value(), 144);
    assert_eq!(started.header.version, 0x3000_0000);
}

/// The height, then `OP_0` where the height takes one byte only; a lock time one below the height.
#[test]
fn derived_the_coinbase_writes_the_height_and_never_repeats() {
    let early = build_coinbase(BlockHeight::new(5), Sats::new(42), &[0x51]);
    let later = build_coinbase(BlockHeight::new(500), Sats::new(42), &[0x51]);

    assert_eq!(early.inputs[0].script_sig, vec![0x55, 0x00]);
    assert_eq!(later.inputs[0].script_sig, vec![0x02, 0xf4, 0x01]);
    assert_eq!(early.inputs[0].sequence, COINBASE_SEQUENCE);
    assert_eq!(early.lock_time, 4);
    assert_eq!(
        early.outputs,
        vec![TransactionOutput {
            value: SerializedAmount(42),
            script_pubkey: vec![0x51].into(),
        }]
    );
}

#[test]
fn derived_a_child_follows_its_parent_in_one_chunk() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let parent = spend(&[node.chain.coinbases[0]], &[COINBASE_VALUE_SATS - 100]);
    let child = spend(
        &[output_of(&parent, 0)],
        &[COINBASE_VALUE_SATS - 100 - FEE_SATS],
    );
    let parent_txid = node.offer(&parent).unwrap();
    let child_txid = node.offer(&child).unwrap();

    let built = node.try_build(AssemblerOptions::DEFAULT).unwrap();

    assert_eq!(
        template_txids(&built.template),
        vec![parent_txid, child_txid]
    );
    assert_eq!(built.chunk_fee_rates.len(), 1);
}

/// The slot lock times are compared with: the next height, and the median of the last eleven times.
#[test]
fn derived_the_slot_after_the_tip_has_the_next_height_and_the_median_time() {
    let node = TestNode::with_spendable_coinbases(1);
    let sixth_from_the_end = node.chain.headers[node.chain.headers.len() - 6];

    let slot = next_block_slot(&node.chain).unwrap();

    let expected = BlockSlot {
        height: BlockHeight::new(node.chain.tip_height() + 1),
        lock_time_cutoff: UnixTimeSeconds::new(i64::from(sixth_from_the_end.time)),
    };
    assert_eq!(slot, expected);
}

/// The commitment written from BIP141 alone: the tree of the witnesses starts with the coinbase, which
/// counts as zero, and is hashed with the value the coinbase hides.
#[test]
fn derived_the_witness_commitment_counts_the_coinbase_first() {
    let mut node = TestNode::with_spendable_coinbases(1);
    node.offer_independent(1);

    let template = node.build();

    let mut leaves = [0; 32].to_vec();
    leaves.extend_from_slice(
        template.transactions[0]
            .identifiers
            .wtxid
            .as_hash()
            .as_bytes(),
    );
    let mut committed = Hash256::double_sha256(&leaves).as_bytes().to_vec();
    committed.extend_from_slice(&[0; 32]);
    let mut expected = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    expected.extend_from_slice(Hash256::double_sha256(&committed).as_bytes());
    assert_eq!(template.witness_commitment_script, expected);
    assert_eq!(
        template.coinbase.outputs.last().unwrap().script_pubkey,
        expected
    );
}

/// The transaction at fault is looked for among those that the request chose, under its limits.
#[test]
fn inverse_the_refused_transaction_is_found_under_the_limits_of_the_request() {
    let mut node = TestNode::with_spendable_coinbases(2);
    // The dearest, too heavy for the small block asked for.
    let heavy = spend(
        &[node.chain.coinbases[0]],
        &vec![(COINBASE_VALUE_SATS - 4_000_000) / 200; 200],
    );
    node.offer(&heavy).unwrap();
    let mut unknown = node.chain.coinbases[1];
    unknown.output_index = 7;
    let at_fault = node.offer_unchecked(&spend(&[unknown], &[1_000]), Sats::new(9_000));
    let request = TemplateRequest {
        now: node.chain.now(),
        coinbase_output_script: &[support::OP_TRUE],
        options: AssemblerOptions {
            max_weight: WeightUnits::new(12_000),
            ..AssemblerOptions::DEFAULT
        },
    };
    let TemplateError::Invalid(refusal) = node.try_build(request.options).unwrap_err() else {
        unreachable!("the coin does not exist");
    };

    let refused = node
        .builder()
        .refused_transaction(&node.mempool, &request, &refusal);

    assert_eq!(refused, Ok(Some(at_fault)));
}

/// A mempool that says a transaction pays more than it does: the coinbase would claim too much. The transaction is
/// named, to take it out, and without it the template is made.
#[test]
fn breaking_a_fee_above_the_real_one_is_refused_with_its_transaction() {
    let mut node = TestNode::with_spendable_coinbases(3);
    let txids = node.offer_independent(3);
    let mut entry = MempoolEntry::clone(&node.mempool.entries[&txids[1]]);
    entry.fee = Sats::new(entry.fee.value() + 1);
    node.mempool.entries.insert(txids[1], Arc::new(entry));

    let TemplateError::Invalid(refusal) = node.try_build(AssemblerOptions::DEFAULT).unwrap_err()
    else {
        unreachable!("the mempool lies");
    };

    let field = EntryField::Fee;
    assert_eq!(refusal, ValidityError::WrongEntry { position: 2, field });
    assert_eq!(node.refused_transaction(&refusal), Some(txids[1]));
    node.mempool.graph.remove_transactions(&[txids[1]]).unwrap();
    assert_eq!(template_txids(&node.build()), [txids[2], txids[0]]);
}

/// A limit above that of the network, nothing kept for the coinbase, or a script to pay larger than what is kept: the
/// mempool overflows, and the miner still has a block, as full as it can be.
#[test]
fn neutral_options_no_block_can_follow_still_give_a_valid_block() {
    /// Taken first: 3,924,000 units together.
    const HEAVY_COUNT: usize = 10;
    /// Of 384 units or so: they fill what is left to less than what a coinbase takes.
    const LIGHT_COUNT: usize = 220;
    const NEARLY_FULL: u64 = 3_999_500;
    let mut node = TestNode::with_spendable_coinbases(HEAVY_COUNT + LIGHT_COUNT);
    for index in 0..HEAVY_COUNT {
        let coinbase = node.chain.coinbases[index];
        let mut heavy = spend(&[coinbase], &[COINBASE_VALUE_SATS - 1_000_000]);
        heavy.outputs.push(TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![0x6a; 98_000].into(),
        });
        node.offer(&heavy).unwrap();
    }
    for index in HEAVY_COUNT..HEAVY_COUNT + LIGHT_COUNT {
        let light = spend(&[node.chain.coinbases[index]], &[COINBASE_VALUE_SATS - 500]);
        node.offer(&light).unwrap();
    }
    let nothing_kept = AssemblerOptions {
        reserved_weight: WeightUnits::ZERO,
        ..AssemblerOptions::DEFAULT
    };
    let above_the_network = AssemblerOptions {
        max_weight: WeightUnits::new(5_000_000),
        ..nothing_kept
    };
    let requests: [(AssemblerOptions, Vec<u8>); 4] = [
        (AssemblerOptions::DEFAULT, vec![support::OP_TRUE]),
        (nothing_kept, vec![support::OP_TRUE]),
        (above_the_network, vec![support::OP_TRUE]),
        (AssemblerOptions::DEFAULT, vec![support::OP_TRUE; 9_000]),
    ];

    for (options, coinbase_output_script) in requests {
        let request = TemplateRequest {
            now: node.chain.now(),
            coinbase_output_script: &coinbase_output_script,
            options,
        };
        let template = node
            .builder()
            .build(&node.mempool, &request)
            .unwrap()
            .template;
        assert!(template.selection_weight.value() > NEARLY_FULL);
        assert!(node.check(&template).is_ok());
    }
}

/// The same for signature operations: those of the script to pay are kept, whatever the options say. The two
/// transactions cost 79,996 of the 80,000 of a block, and the coinbase 20.
#[test]
fn neutral_the_signature_operations_of_the_coinbase_are_always_kept() {
    const OP_CHECKSIG: u8 = 0xac;
    let mut node = TestNode::with_spendable_coinbases(2);
    for (index, operations) in [(0, 19_990), (1, 9)] {
        let mut transaction = spend(
            &[node.chain.coinbases[index]],
            &[COINBASE_VALUE_SATS - 40_000],
        );
        transaction.outputs.push(TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![OP_CHECKSIG; operations].into(),
        });
        node.offer(&transaction).unwrap();
    }
    let request = TemplateRequest {
        now: node.chain.now(),
        coinbase_output_script: &[OP_CHECKSIG; 5],
        options: AssemblerOptions {
            coinbase_sigops_reserved: SigopCost::ZERO,
            ..AssemblerOptions::DEFAULT
        },
    };

    let built = node.builder().build(&node.mempool, &request).unwrap();

    assert_eq!(built.template.transactions.len(), 1);
    assert!(node.check(&built.template).is_ok());
}

/// A chain with the difficulty of the first block of mainnet, `count` blocks after it, ten minutes apart.
fn on_mainnet(count: usize) -> TestNode {
    let mut node = TestNode::with_spendable_coinbases(0);
    node.chain = TestChain::from_genesis();
    for _ in 0..count {
        node.chain.mine(&[]);
    }
    node.chain.network = &NetworkParameters::MAINNET;
    node.chain.deployments = &[];
    for header in &mut node.chain.headers {
        header.bits = 0x1d00_ffff;
    }
    node
}

/// The first 2,016 blocks take 2,015 intervals of ten minutes. The target of the next ones, worked out apart, is the
/// one before times 1,209,000 over 1,209,600.
#[test]
fn derived_the_difficulty_of_a_template_is_that_of_its_period() {
    let last_of_the_period = on_mainnet(2_014).build();
    let first_of_the_next = on_mainnet(2_015).build();

    assert_eq!(last_of_the_period.header.bits, 0x1d00_ffff);
    assert_eq!(first_of_the_next.height.value(), 2_016);
    assert_eq!(first_of_the_next.header.bits, 0x1d00_ffde);
}

/// A miner whose clock is late still gets a block, at the earliest time it may have: one second after the median of
/// the last eleven.
#[test]
fn passing_a_late_clock_gives_the_earliest_time() {
    let node = TestNode::with_spendable_coinbases(1);
    let request = TemplateRequest {
        now: UnixTimeSeconds::new(node.chain.now().seconds() - 5_000),
        coinbase_output_script: &[support::OP_TRUE],
        options: AssemblerOptions::DEFAULT,
    };

    let built = node.builder().build(&node.mempool, &request).unwrap();

    let median = node.chain.headers[node.chain.headers.len() - 6].time;
    assert_eq!(built.template.header.time, median + 1);
    let earliest = built.template.minimum_time;
    assert_eq!(earliest, UnixTimeSeconds::new(i64::from(median) + 1));
}

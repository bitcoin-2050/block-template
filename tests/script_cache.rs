// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The scripts already verified: found by the check of a template, which runs none of them again,
//! and never more than the memory allowed.

mod support;

use bitcoin2050_block_template::script_checks::{
    DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES, ScriptExecutionCache, verify_transaction_scripts,
    verify_transaction_scripts_in_block,
};
use bitcoin2050_block_template::{BlockTemplate, ScriptRunCounts, TemplateBuilder};
use bitcoin2050_primitives::{Hash256, Witness, Wtxid};
use bitcoin2050_script::{InputError, ScriptError, ScriptFlags, VerificationFlags};
use bitcoin2050_validation::verify::InputRejection;
use support::{COINBASE_VALUE_SATS, FEE_SATS, OP_TRUE, TestNode, spend};

/// Room for a few hundred entries.
const SMALL_BUDGET_BYTES: usize = 32 * 1024;

fn node_with_two_transactions() -> (TestNode, BlockTemplate) {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let template = node.build();
    (node, template)
}

fn counts_with(
    node: &TestNode,
    cache: &ScriptExecutionCache,
    template: &BlockTemplate,
) -> ScriptRunCounts {
    TemplateBuilder::new(&node.chain, &node.verifier, cache)
        .check(template, node.chain.now())
        .unwrap()
}

fn wtxid_numbered(number: u32) -> Wtxid {
    let mut bytes = [0_u8; 32];
    bytes[..4].copy_from_slice(&number.to_le_bytes());
    Wtxid::from_hash(Hash256::from_bytes(bytes))
}

#[test]
fn passing_a_template_of_known_transactions_runs_no_script() {
    let (node, template) = node_with_two_transactions();

    let counts = counts_with(&node, &node.mempool.script_cache, &template);

    let expected = ScriptRunCounts {
        run: 0,
        from_cache: 2,
    };
    assert_eq!(counts, expected);
}

/// An item left under the result: a witness script must end with one item alone (BIP141), in a block
/// and before it.
#[test]
fn breaking_a_transaction_whose_scripts_fail_is_named_with_its_input() {
    let node = TestNode::with_spendable_coinbases(1);
    let mut failing = spend(
        &[node.chain.coinbases[0]],
        &[COINBASE_VALUE_SATS - FEE_SATS],
    );
    failing.inputs[0].witness = Witness::from_items(vec![vec![0x01], vec![OP_TRUE]]);
    let spent_outputs = node.spent_outputs(&failing);

    let before_a_block = verify_transaction_scripts(
        &node.verifier,
        &failing,
        &spent_outputs,
        VerificationFlags::STANDARD,
    );
    let in_a_block = verify_transaction_scripts_in_block(
        &node.verifier,
        &failing,
        &spent_outputs,
        node.chain.next_block_rules(),
    );

    let expected = Err(InputRejection {
        input_index: 0,
        error: InputError::Script(ScriptError::CleanStack),
    });
    assert_eq!(before_a_block, expected);
    assert_eq!(in_a_block, expected);
}

/// One spent output for each input, no more and no less.
#[test]
fn breaking_a_missing_spent_output_is_refused() {
    let node = TestNode::with_spendable_coinbases(2);
    let transaction = spend(&node.chain.coinbases[..2], &[COINBASE_VALUE_SATS]);
    let mut spent_outputs = node.spent_outputs(&transaction);
    spent_outputs.pop();

    let refusal = verify_transaction_scripts(
        &node.verifier,
        &transaction,
        &spent_outputs,
        VerificationFlags::STANDARD,
    );

    let expected = InputRejection {
        input_index: 1,
        error: InputError::SpentOutputCount {
            input_count: 2,
            spent_output_count: 1,
        },
    };
    assert_eq!(refusal, Err(expected));
}

#[test]
fn neutral_a_check_leaves_the_cache_as_it_was() {
    let (node, template) = node_with_two_transactions();
    let cache = node.mempool.script_cache.clone();

    let first = counts_with(&node, &cache, &template);
    let second = counts_with(&node, &cache, &template);

    assert_eq!(first, second);
    assert_eq!(cache.len(), 2);
}

#[test]
fn neutral_a_cache_without_memory_holds_nothing_and_changes_no_verdict() {
    let (node, template) = node_with_two_transactions();
    let mut cache = ScriptExecutionCache::with_budget(0);
    cache.insert(wtxid_numbered(1), ScriptFlags::NONE);

    let counts = counts_with(&node, &cache, &template);

    assert!(cache.is_empty());
    assert_eq!(counts.run, 2);
}

/// Without a cache, with an entry forgotten, or held under other rules: the scripts run again, and
/// the verdict is the same.
#[test]
fn inverse_an_entry_gone_or_under_other_rules_is_checked_again() {
    let (node, template) = node_with_two_transactions();
    let first_wtxid = template.transactions[0].identifiers.wtxid;
    let second_wtxid = template.transactions[1].identifiers.wtxid;
    let mut cache = node.mempool.script_cache.clone();

    let without_cache = counts_with(&node, &ScriptExecutionCache::new(), &template);
    cache.forget(&first_wtxid);
    let one_forgotten = counts_with(&node, &cache, &template);
    cache.insert(second_wtxid, ScriptFlags::NONE);
    let other_rules = counts_with(&node, &cache, &template);

    assert_eq!((without_cache.run, without_cache.from_cache), (2, 0));
    assert_eq!((one_forgotten.run, one_forgotten.from_cache), (1, 1));
    assert_eq!((other_rules.run, other_rules.from_cache), (2, 0));
}

/// An entry is taken under the rules it passed, once.
#[test]
fn inverse_a_taken_entry_is_gone_until_it_is_inserted_again() {
    let (node, template) = node_with_two_transactions();
    let rules = node.chain.next_block_rules();
    let wtxid = template.transactions[0].identifiers.wtxid;
    let mut cache = node.mempool.script_cache.clone();

    assert!(!cache.take(wtxid, ScriptFlags::NONE));
    assert!(cache.take(wtxid, rules));
    assert!(!cache.take(wtxid, rules));
    cache.insert(wtxid, rules);
    assert!(cache.contains(wtxid, rules));
}

/// Past its bound the oldest entries leave first, the newest stay, and the table never outgrows its
/// budget.
#[test]
fn derived_the_cache_stays_within_its_budget_and_lets_the_oldest_go_first() {
    let default_cache = ScriptExecutionCache::new();
    let mut cache = ScriptExecutionCache::with_budget(SMALL_BUDGET_BYTES);
    let capacity = cache.capacity_entries();
    let inserted = u32::try_from(capacity * 3).unwrap();

    for number in 0..inserted {
        cache.insert(wtxid_numbered(number), ScriptFlags::NONE);
        assert!(cache.len() <= capacity);
        assert!(cache.table_bytes() <= SMALL_BUDGET_BYTES);
    }

    assert!(capacity > 100, "{capacity}");
    assert!(!cache.contains(wtxid_numbered(0), ScriptFlags::NONE));
    assert!(cache.contains(wtxid_numbered(inserted - 1), ScriptFlags::NONE));
    assert_eq!(DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES, 16 * 1024 * 1024);
    // Half of 16 MiB in buckets, the largest power of two, seven eighths full.
    assert_eq!(default_cache.capacity_entries(), 114_688);
}

/// Full, the cache forgets an eighth of its entries, the oldest, each time it needs room: the others
/// still save their scripts.
#[test]
fn derived_a_full_cache_forgets_an_eighth_at_a_time() {
    let mut cache = ScriptExecutionCache::with_budget(SMALL_BUDGET_BYTES);
    let capacity = u32::try_from(cache.capacity_entries()).unwrap();
    let eighth = capacity / 8;
    for number in 0..capacity {
        cache.insert(wtxid_numbered(number), ScriptFlags::NONE);
    }

    for round in 0..10 {
        let first_of_the_round = capacity + round * eighth;
        for number in first_of_the_round..first_of_the_round + eighth {
            cache.insert(wtxid_numbered(number), ScriptFlags::NONE);
            let inserted_in_the_round = number - first_of_the_round + 1;
            let expected = capacity - eighth + inserted_in_the_round;
            assert_eq!(u32::try_from(cache.len()).unwrap(), expected);
        }
        let last_forgotten = (round + 1) * eighth - 1;
        assert!(!cache.contains(wtxid_numbered(last_forgotten), ScriptFlags::NONE));
        assert!(cache.contains(wtxid_numbered(last_forgotten + 1), ScriptFlags::NONE));
    }
}

/// Half of the budget, from the first entry to the last, whatever comes and goes: the other half is for
/// the table it is rebuilt into.
#[test]
fn neutral_the_table_keeps_its_size_whatever_comes_and_goes() {
    let mut cache = ScriptExecutionCache::with_budget(SMALL_BUDGET_BYTES);
    assert_eq!(cache.table_bytes(), 0);
    assert!(cache.is_empty());
    cache.insert(wtxid_numbered(0), ScriptFlags::NONE);
    let whole_table_bytes = cache.table_bytes();
    assert!(!cache.is_empty());

    for number in 1..5_000 {
        cache.insert(wtxid_numbered(number), ScriptFlags::NONE);
        if number % 3 == 0 {
            cache.forget(&wtxid_numbered(number - 1));
        }
        cache.insert(wtxid_numbered(number), ScriptFlags::NONE);
        assert!(cache.table_bytes() <= whole_table_bytes, "entry {number}");
    }

    assert!(whole_table_bytes > SMALL_BUDGET_BYTES / 4);
    assert!(whole_table_bytes <= SMALL_BUDGET_BYTES / 2);
}

/// Three times what the default cache holds, one after the other: an entry never costs a table.
#[test]
fn passing_the_default_cache_takes_entries_for_as_long_as_they_come() {
    let mut cache = ScriptExecutionCache::new();
    let inserted = 3 * u32::try_from(cache.capacity_entries()).unwrap();

    for number in 0..inserted {
        cache.insert(wtxid_numbered(number), ScriptFlags::NONE);
    }

    assert!(cache.contains(wtxid_numbered(inserted - 1), ScriptFlags::NONE));
    assert!(cache.len() > cache.capacity_entries() / 8 * 7);
}

/// Forgotten whatever rules it passed under, held again once inserted again.
#[test]
fn derived_a_forgotten_entry_comes_back_with_its_next_insertion() {
    let mut cache = ScriptExecutionCache::new();
    let wtxid = wtxid_numbered(7);
    cache.insert(wtxid, ScriptFlags::NONE);

    assert!(cache.forget(&wtxid));
    assert!(!cache.forget(&wtxid));
    assert!(!cache.contains(wtxid, ScriptFlags::NONE));
    cache.insert(wtxid, ScriptFlags::NONE);
    assert!(cache.contains(wtxid, ScriptFlags::NONE));
}

/// The memory of a full table is that of its budget, and one of its own transactions, chased from a mempool and received
/// again, asks for no more.
#[test]
fn neutral_a_transaction_inserted_again_does_not_grow_a_full_cache() {
    let mut cache = ScriptExecutionCache::with_budget(SMALL_BUDGET_BYTES);
    let capacity = u32::try_from(cache.capacity_entries()).unwrap();
    for number in 0..capacity {
        cache.insert(wtxid_numbered(number), ScriptFlags::NONE);
    }
    let full_table_bytes = cache.table_bytes();

    cache.insert(wtxid_numbered(capacity - 1), ScriptFlags::POST_TAPROOT);

    assert_eq!(cache.table_bytes(), full_table_bytes);
    assert_eq!(cache.len(), cache.capacity_entries());
    assert!(cache.contains(wtxid_numbered(capacity - 1), ScriptFlags::POST_TAPROOT));
}

/// The budget holds the table and the one it is rebuilt into, for any budget and any order of calls.
#[test]
fn derived_the_budget_holds_in_any_order_of_calls() {
    /// A wtxid, its rules, its generation, and the byte that the table keeps of each bucket.
    const BUCKET_BYTES: usize = 32 + 4 + 4 + 1;
    for buckets in [8_usize, 16, 128, 1_024] {
        let most_table_bytes = buckets * BUCKET_BYTES;
        let mut cache = ScriptExecutionCache::with_budget(2 * most_table_bytes);
        let capacity = u32::try_from(cache.capacity_entries()).unwrap();
        let mut largest_bytes = 0;
        let mut random: u32 = 1;
        for _ in 0..200_000 {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let wtxid = wtxid_numbered((random >> 8) % (capacity + capacity / 4));
            if random.is_multiple_of(7) {
                cache.forget(&wtxid);
            } else {
                cache.insert(wtxid, ScriptFlags::NONE);
            }
            largest_bytes = largest_bytes.max(cache.table_bytes());
        }
        assert_eq!(largest_bytes, most_table_bytes, "{buckets} buckets");
    }
}

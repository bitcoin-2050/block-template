// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The scripts of a block that every other rule lets through, run once the chain it was checked on is given back: a node goes
//! on connecting blocks meanwhile, and several threads share the scripts.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_primitives::{Block, Wtxid};
use bitcoin2050_script::sighash::TransactionDigests;
use bitcoin2050_script::{InputError, ScriptFlags, SignatureVerifier, SpentOutput, verify_input};
use bitcoin2050_validation::verify::InputRejection;

use super::ValidityError;
use crate::script_checks::digests_of;

/// How long the calling thread works alone: most blocks are done by then, and waking the others takes a part of it.
const TIME_ALONE: Duration = Duration::from_millis(1);
/// The inputs a thread takes at once: few enough for the last ones not to be waited for, and enough for the threads not to
/// meet at every input.
const INPUTS_TAKEN_AT_ONCE: usize = 4;

/// The scripts of a block that passed every other rule ([`TemplateBuilder::check_all_but_scripts`]), with the coins they spend:
/// nothing of the chain is needed to run them.
///
/// [`TemplateBuilder::check_all_but_scripts`]: crate::TemplateBuilder::check_all_but_scripts
#[derive(Debug, Clone)]
pub struct ScriptsLeft {
    rules: ScriptFlags,
    transactions: Vec<ScriptsOfTransaction>,
}

/// The coins that a transaction of the block spends.
#[derive(Debug, Clone)]
struct ScriptsOfTransaction {
    /// Its position in the block.
    position: usize,
    spent_outputs: Vec<SpentOutput>,
}

impl ScriptsLeft {
    /// None yet, of a block under `rules`.
    pub(super) const fn none_under(rules: ScriptFlags) -> ScriptsLeft {
        ScriptsLeft {
            rules,
            transactions: Vec::new(),
        }
    }

    /// Adds those of the transaction at `position`, after all those before it in the block.
    pub(super) fn add(&mut self, position: usize, spent_outputs: Vec<SpentOutput>) {
        self.transactions.push(ScriptsOfTransaction {
            position,
            spent_outputs,
        });
    }

    /// Whether none is left: the scripts of every transaction were known to pass.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    /// The rules they run under.
    #[must_use]
    pub const fn rules(&self) -> ScriptFlags {
        self.rules
    }

    /// The transactions of `block`, the one that was checked, that they belong to: once [`Self::run`] let them pass, a
    /// [`ScriptExecutionCache`](crate::script_checks::ScriptExecutionCache) spares them the next time.
    #[must_use]
    pub fn wtxids_in(&self, block: &Block) -> Vec<Wtxid> {
        let positions = self.transactions.iter().map(|scripts| scripts.position);
        let transactions = positions.filter_map(|position| block.transactions.get(position));
        transactions
            .map(|transaction| transaction.identifiers().wtxid)
            .collect()
    }

    /// Runs them for `block`, the one that was checked, on the calling thread, and on up to `thread_count` in all when they
    /// take long.
    ///
    /// # Errors
    ///
    /// [`ValidityError::Scripts`], the first in the order of the block whatever the threads:
    /// [`TemplateBuilder::check_unfinished_block`](crate::TemplateBuilder::check_unfinished_block) tells the same.
    pub fn run(
        &self,
        block: &Block,
        verifier: &SignatureVerifier,
        thread_count: NonZeroUsize,
    ) -> Result<(), ValidityError> {
        let mut inputs = Vec::new();
        let mut digests = Vec::with_capacity(self.transactions.len());
        for scripts in &self.transactions {
            let position = scripts.position;
            // A block shorter than the one that was checked has none of its scripts here.
            let transaction = block
                .transactions
                .get(position)
                .ok_or(ValidityError::BlockLength)?;
            let of_transaction =
                digests_of(transaction, &scripts.spent_outputs).map_err(|rejection| {
                    ValidityError::Scripts {
                        position,
                        rejection,
                    }
                })?;
            for input_index in 0..transaction.inputs.len() {
                inputs.push(InputToRun {
                    transaction: digests.len(),
                    input_index,
                });
            }
            digests.push(of_transaction);
        }
        let shared = SharedInputs {
            inputs: &inputs,
            digests: &digests,
            verifier,
            rules: self.rules,
            next: AtomicUsize::new(0),
            first_failure: Mutex::new(None),
            first_failed_place: AtomicUsize::new(usize::MAX),
        };
        shared.run_with(thread_count);
        match shared.into_first_failure() {
            Some(failure) => Err(self.refusal_of(&inputs, &failure)),
            None => Ok(()),
        }
    }

    /// The refusal of the block for `failure`, whose place is among `inputs`.
    fn refusal_of(&self, inputs: &[InputToRun], failure: &FailedInput) -> ValidityError {
        let named = inputs.get(failure.place).and_then(|input| {
            let scripts = self.transactions.get(input.transaction)?;
            Some((scripts.position, input.input_index))
        });
        let (position, input_index) = named.unwrap_or_default();
        ValidityError::Scripts {
            position,
            rejection: InputRejection {
                input_index,
                error: failure.error,
            },
        }
    }
}

/// An input whose script is to run.
#[derive(Debug, Clone, Copy)]
struct InputToRun {
    /// The place of its transaction among those whose scripts are left.
    transaction: usize,
    input_index: usize,
}

/// An input whose script failed, by its place among those to run.
struct FailedInput {
    place: usize,
    error: InputError,
}

/// The inputs that the threads take in order, each once.
struct SharedInputs<'block> {
    inputs: &'block [InputToRun],
    digests: &'block [TransactionDigests<'block>],
    verifier: &'block SignatureVerifier,
    rules: ScriptFlags,
    /// The place of the first input that nobody took.
    next: AtomicUsize,
    first_failure: Mutex<Option<FailedInput>>,
    /// Its place, read before each input: what comes after it changes no verdict.
    first_failed_place: AtomicUsize,
}

/// What a thread does when its time is over.
#[derive(Clone, Copy)]
enum WorksUntil {
    /// It leaves the inputs that nobody took.
    Instant(Instant),
    /// It goes on to the last.
    TheEnd,
}

impl SharedInputs<'_> {
    fn run_with(&self, thread_count: NonZeroUsize) {
        let helper_count = thread_count.get().saturating_sub(1);
        if helper_count > 0 {
            self.work(WorksUntil::Instant(Instant::now() + TIME_ALONE));
        }
        let left_count = self
            .inputs
            .len()
            .saturating_sub(self.next.load(Ordering::Relaxed));
        let turns_left = left_count.div_ceil(INPUTS_TAKEN_AT_ONCE);
        thread::scope(|scope| {
            for _ in 0..helper_count.min(turns_left.saturating_sub(1)) {
                let started = thread::Builder::new()
                    .name("block-scripts".to_owned())
                    .spawn_scoped(scope, || self.work(WorksUntil::TheEnd));
                if started.is_err() {
                    // No thread to be had: those there are do it all.
                    break;
                }
            }
            self.work(WorksUntil::TheEnd);
        });
    }

    /// Runs inputs nobody took, in order, until there is none.
    fn work(&self, until: WorksUntil) {
        loop {
            let is_over = match until {
                WorksUntil::Instant(end) => Instant::now() >= end,
                WorksUntil::TheEnd => false,
            };
            if is_over {
                return;
            }
            let start = self.next.fetch_add(INPUTS_TAKEN_AT_ONCE, Ordering::Relaxed);
            if start >= self.inputs.len() {
                return;
            }
            let taken = self.inputs.iter().enumerate().skip(start);
            for (place, input) in taken.take(INPUTS_TAKEN_AT_ONCE) {
                if place > self.first_failed_place.load(Ordering::Relaxed) {
                    // Those taken later come after it too.
                    return;
                }
                self.run_input(place, *input);
            }
        }
    }

    fn run_input(&self, place: usize, input: InputToRun) {
        let Some(digests) = self.digests.get(input.transaction) else {
            return;
        };
        let verdict = verify_input(self.verifier, digests, input.input_index, self.rules);
        if let Err(error) = verdict {
            self.note_failure(FailedInput { place, error });
        }
    }

    /// Keeps `failure` if none before it in the block is known: the threads tell theirs in any order.
    fn note_failure(&self, failure: FailedInput) {
        let mut first = self
            .first_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if first
            .as_ref()
            .is_none_or(|known| failure.place < known.place)
        {
            self.first_failed_place
                .store(failure.place, Ordering::Relaxed);
            *first = Some(failure);
        }
    }

    fn into_first_failure(self) -> Option<FailedInput> {
        self.first_failure
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_script::ScriptError;

    use super::*;

    /// The threads tell what they found in the order they found it: the earliest in the block is kept, and what comes after
    /// it is not run any more.
    #[test]
    fn derived_the_failure_kept_is_the_earliest_in_whatever_order_they_are_told() {
        const EARLIEST: usize = 3;
        for places in [[EARLIEST, 5, 9], [9, EARLIEST, 5], [9, 5, EARLIEST]] {
            let verifier = SignatureVerifier::new();
            let shared = SharedInputs {
                inputs: &[],
                digests: &[],
                verifier: &verifier,
                rules: ScriptFlags::POST_TAPROOT,
                next: AtomicUsize::new(0),
                first_failure: Mutex::new(None),
                first_failed_place: AtomicUsize::new(usize::MAX),
            };

            for place in places {
                let error = InputError::Script(ScriptError::EvalFalse);
                shared.note_failure(FailedInput { place, error });
            }

            assert_eq!(shared.first_failed_place.load(Ordering::Relaxed), EARLIEST);
            let kept = shared.into_first_failure().map(|failure| failure.place);
            assert_eq!(kept, Some(EARLIEST), "{places:?}");
        }
    }
}

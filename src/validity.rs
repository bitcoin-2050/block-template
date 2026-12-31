// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A block checked as nodes check it, but for its proof of work, which whoever mines it has still to
//! make:
//!
//! 1. it builds on the tip, and its Merkle root is that of its transactions, if it is made yet;
//! 2. its size, each transaction alone, the signature operations of its scripts;
//! 3. its header, in its place in the chain;
//! 4. the lock times, the height the coinbase writes, the witness commitment, the weight;
//! 5. its transactions, connected one after the other to the coins of the chain: maturity, amounts,
//!    relative locks, signature operations, scripts;
//! 6. what the coinbase claims.
//!
//! A template also says things of its block, for the software that mines it. In a template made by
//! somebody else nothing of it is believed: the height is that of the chain, the rest is computed
//! from the transactions, and what the template says is compared with it at the end.
//!
//! Nothing of it touches the chain.

mod block_form;
mod connection;
mod error;
mod rules;
mod scripts_left;
mod statements;

use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds};
use bitcoin2050_primitives::{Block, BlockHeader};
use bitcoin2050_script::SignatureVerifier;

use block_form::BlockForm;
pub(crate) use block_form::header_and_count_bytes;
use connection::{ConnectedBlock, Connection, ScriptsOfTheBlock, ScriptsRun};
pub use error::{EntryField, TemplateField, ValidityError};
pub(crate) use rules::{check_coinbase_alone, starts_with_its_height};
pub use scripts_left::ScriptsLeft;

use crate::chain::TemplateChain;
use crate::script_checks::KnownScripts;
use crate::template::{BlockTemplate, TRANSACTIONS_WORTH_A_THREAD};

/// The transactions of a block whose scripts were run to check it, and those the cache had seen
/// pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScriptRunCounts {
    /// Transactions whose scripts ran.
    pub run: usize,
    /// Transactions whose scripts were known to pass under the rules of the block.
    pub from_cache: usize,
}

/// What blocks are checked with: the chain, the scripts already known to pass, and the clock.
pub(crate) struct BlockChecker<'node, Chain: ?Sized> {
    pub(crate) chain: &'node Chain,
    pub(crate) known_scripts: &'node dyn KnownScripts,
    pub(crate) verifier: &'node SignatureVerifier,
    pub(crate) now: UnixTimeSeconds,
}

/// The Merkle root of the header is that of the transactions, and of no other list of them
/// (CVE-2012-2459).
fn check_merkle_root(block: &Block) -> Result<(), ValidityError> {
    let computed = block.compute_merkle_root();
    if computed.root() != block.header.merkle_root {
        return Err(ValidityError::MerkleRoot);
    }
    if computed.is_mutated() {
        return Err(ValidityError::RepeatedTransactions);
    }
    Ok(())
}

impl<Chain: TemplateChain + ?Sized> BlockChecker<'_, Chain> {
    /// Checks a template this crate has just assembled on the tip: what it says was computed for it,
    /// and is not computed again.
    pub(crate) fn check_just_assembled(
        &self,
        template: &BlockTemplate,
    ) -> Result<ScriptRunCounts, ValidityError> {
        self.check_on_tip(&template.header)?;
        let block = BlockForm::just_assembled(template);
        if block.others.len() < TRANSACTIONS_WORTH_A_THREAD {
            return Ok(self.check_rules(&block, ScriptsRun::AtOnce)?.scripts);
        }
        let checked_beside = std::thread::scope(|scope| {
            let alone = std::thread::Builder::new()
                .name("template-rules".to_owned())
                .spawn_scoped(scope, || rules::check_transactions_alone(&block));
            let connected = self.check_from_its_place_on(&block, ScriptsRun::AtOnce);
            // No thread to be had, or one that panicked: these rules are checked here.
            let alone = alone.ok().and_then(|alone| alone.join().ok());
            (alone, connected)
        });
        let (alone, connected) = checked_beside;
        // The first rule broken is told, in the order of nodes.
        alone.unwrap_or_else(|| rules::check_transactions_alone(&block))?;
        Ok(connected?.scripts)
    }

    /// Checks a template made by anyone
    /// ([`TemplateBuilder::check`](crate::template::TemplateBuilder::check)).
    pub(crate) fn check_template(
        &self,
        template: &BlockTemplate,
    ) -> Result<ScriptRunCounts, ValidityError> {
        self.check_on_tip(&template.header)?;
        let expected = self.next_height()?;
        if template.height != expected {
            return Err(ValidityError::Height {
                stated: template.height,
                expected,
            });
        }
        let others = template.transactions.iter();
        let block = BlockForm::made_by_anyone(
            &template.header,
            expected,
            &template.coinbase,
            others.map(|entry| entry.transaction.as_ref()),
        );
        let connected = self.check_rules(&block, ScriptsRun::AtOnce)?;
        statements::check_statements(self.chain, template, &block, &connected)?;
        Ok(connected.scripts)
    }

    /// Checks a block made by anyone
    /// ([`TemplateBuilder::check_block`](crate::template::TemplateBuilder::check_block)).
    pub(crate) fn check_block(&self, block: &Block) -> Result<ScriptRunCounts, ValidityError> {
        self.check_on_tip(&block.header)?;
        check_merkle_root(block)?;
        self.check_unfinished_block(block)
    }

    /// Checks a block whose Merkle root is not made yet
    /// ([`TemplateBuilder::check_unfinished_block`](crate::template::TemplateBuilder::check_unfinished_block)).
    pub(crate) fn check_unfinished_block(
        &self,
        block: &Block,
    ) -> Result<ScriptRunCounts, ValidityError> {
        let block = self.form_on_the_tip(block)?;
        Ok(self.check_rules(&block, ScriptsRun::AtOnce)?.scripts)
    }

    /// The same, but for the scripts, given back with the coins they spend
    /// ([`TemplateBuilder::check_all_but_scripts`](crate::template::TemplateBuilder::check_all_but_scripts)).
    pub(crate) fn check_all_but_scripts(
        &self,
        block: &Block,
    ) -> Result<ScriptsLeft, ValidityError> {
        let block = self.form_on_the_tip(block)?;
        Ok(self.check_rules(&block, ScriptsRun::Later)?.scripts_left)
    }

    /// `block`, made by anyone to follow the tip.
    fn form_on_the_tip<'block>(
        &self,
        block: &'block Block,
    ) -> Result<BlockForm<'block>, ValidityError> {
        self.check_on_tip(&block.header)?;
        let (first, others) = block
            .transactions
            .split_first()
            .ok_or(ValidityError::BlockLength)?;
        let height = self.next_height()?;
        Ok(BlockForm::made_by_anyone(
            &block.header,
            height,
            first,
            others.iter(),
        ))
    }

    fn check_on_tip(&self, header: &BlockHeader) -> Result<(), ValidityError> {
        if header.previous_block_hash != self.chain.tip().block_hash {
            return Err(ValidityError::NotOnTip);
        }
        Ok(())
    }

    /// The height after the tip.
    fn next_height(&self) -> Result<BlockHeight, ValidityError> {
        BlockHeight::new(self.chain.tip().height)
            .next()
            .ok_or(ValidityError::ChainContext)
    }

    /// Every rule of a block on the tip, its scripts run as `scripts_run` says.
    fn check_rules(
        &self,
        block: &BlockForm<'_>,
        scripts_run: ScriptsRun,
    ) -> Result<ConnectedBlock, ValidityError> {
        rules::check_transactions_alone(block)?;
        self.check_from_its_place_on(block, scripts_run)
    }

    /// Those that follow the rules of each transaction alone.
    fn check_from_its_place_on(
        &self,
        block: &BlockForm<'_>,
        scripts_run: ScriptsRun,
    ) -> Result<ConnectedBlock, ValidityError> {
        rules::check_in_its_place(self.chain, block, self.now)?;
        let scripts = ScriptsOfTheBlock {
            known: self.known_scripts,
            verifier: self.verifier,
            run: scripts_run,
        };
        Connection::new(self.chain, scripts, block).check()
    }
}

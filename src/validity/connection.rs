// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transactions of a block connected, one after the other, to the coins of the chain: maturity,
//! amounts, relative locks, signature operations, scripts; then what the coinbase claims.
//!
//! Nothing of it touches the chain: the coins the block spends and creates are noted aside.

use bitcoin2050_consensus::{
    Bip30Check, BlockHeight, UnixTimeSeconds, bip30_check, block_subsidy_sats,
};
use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;
use bitcoin2050_primitives::{OutPoint, Transaction, Txid, Wtxid};
use bitcoin2050_script::sigops::{
    MAX_BLOCK_SIGOPS_COST, legacy_sigop_count, transaction_sigop_cost,
};
use bitcoin2050_script::{ScriptFlags, SignatureVerifier, SpentOutput};
use bitcoin2050_utxo_store::{Coin, is_unspendable};
use bitcoin2050_validation::verify::{InputRejection, SequenceLocks, SpentCoin, check_amounts};

use super::block_form::{BlockForm, PlacedTransaction};
use super::{EntryField, ScriptRunCounts, ScriptsLeft, ValidityError};
use crate::chain::TemplateChain;
use crate::identifier_tables::{IdentifierHashing, IdentifierMap, IdentifierSet};
use crate::script_checks::{KnownScripts, verify_transaction_scripts_in_block};
use crate::units::{Sats, SigopCost};

/// What a valid block costs and pays, computed from its transactions and the coins they spend.
pub(super) struct ConnectedBlock {
    /// What each transaction after the first one costs, in order.
    pub(super) costs: Vec<TransactionCosts>,
    /// Their fees.
    pub(super) fees: Sats,
    /// What the coinbase may claim.
    pub(super) coinbase_value: Sats,
    pub(super) scripts: ScriptRunCounts,
    /// The scripts that did not run; none unless they were to be left.
    pub(super) scripts_left: ScriptsLeft,
}

/// When the scripts of the block run.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ScriptsRun {
    /// As each transaction is connected.
    AtOnce,
    /// Later, by whoever asked for the check.
    Later,
}

/// What the scripts of the block are run with, and when.
#[derive(Clone, Copy)]
pub(super) struct ScriptsOfTheBlock<'check> {
    /// Those that need not run.
    pub(super) known: &'check dyn KnownScripts,
    pub(super) verifier: &'check SignatureVerifier,
    pub(super) run: ScriptsRun,
}

/// What a transaction pays, and what its signature operations cost.
#[derive(Clone, Copy)]
pub(super) struct TransactionCosts {
    pub(super) fee: Sats,
    pub(super) sigop_cost: SigopCost,
}

/// The block connected to the coins of the chain, which are only read.
pub(super) struct Connection<'check, Chain: ?Sized> {
    chain: &'check Chain,
    scripts_of_the_block: ScriptsOfTheBlock<'check>,
    block: &'check BlockForm<'check>,
    rules: ScriptFlags,
    /// The median time past of the parent, the same for every transaction; `None` when the chain lacks a
    /// header.
    parent_median_time_past: Option<i64>,
    /// The transactions connected so far, whose outputs the next ones may spend.
    connected: IdentifierMap<Txid, &'check Transaction>,
    spent: IdentifierSet<OutPoint>,
    /// The coins of the transaction being connected: one list for them all, thousands of times filled again.
    coins: Vec<Coin>,
    fees: Sats,
    sigop_cost: SigopCost,
    /// What each transaction after the first one costs, in order.
    costs: Vec<TransactionCosts>,
    scripts: ScriptRunCounts,
    scripts_left: ScriptsLeft,
    /// The first script that failed. Nodes run the scripts beside the other rules, and name another
    /// rule first when one is broken too.
    first_script_failure: Option<ValidityError>,
}

impl<'check, Chain: TemplateChain + ?Sized> Connection<'check, Chain> {
    pub(super) fn new(
        chain: &'check Chain,
        scripts_of_the_block: ScriptsOfTheBlock<'check>,
        block: &'check BlockForm<'check>,
    ) -> Connection<'check, Chain> {
        let block_hash = block.header.block_hash();
        let network = chain.network().network();
        let transactions = block.others.iter().map(|placed| placed.transaction);
        let input_count = transactions.map(|other| other.inputs.len()).sum();
        let rules = ScriptFlags::for_block(network, block.height, &block_hash);
        Connection {
            chain,
            scripts_of_the_block,
            block,
            rules,
            parent_median_time_past: chain
                .median_time_past_at(BlockHeight::new(chain.tip().height))
                .map(UnixTimeSeconds::seconds),
            connected: IdentifierMap::with_capacity_and_hasher(
                block.others.len().saturating_add(1),
                IdentifierHashing::default(),
            ),
            spent: IdentifierSet::with_capacity_and_hasher(
                input_count,
                IdentifierHashing::default(),
            ),
            coins: Vec::new(),
            fees: Sats::ZERO,
            sigop_cost: SigopCost::ZERO,
            costs: Vec::with_capacity(block.others.len()),
            scripts: ScriptRunCounts::default(),
            scripts_left: ScriptsLeft::none_under(rules),
            first_script_failure: None,
        }
    }

    /// Connects every transaction, and gives what the block turns out to cost and to pay.
    pub(super) fn check(mut self) -> Result<ConnectedBlock, ValidityError> {
        self.check_bip30()?;
        let block = self.block;
        self.connect_coinbase(block.coinbase)?;
        for (position, placed) in (1..).zip(&block.others) {
            self.connect_transaction(position, placed)?;
        }
        let coinbase_value = self.allowed_coinbase_value()?;
        self.check_coinbase_amount(coinbase_value)?;
        if let Some(script_failure) = self.first_script_failure {
            return Err(script_failure);
        }
        Ok(ConnectedBlock {
            costs: self.costs,
            fees: self.fees,
            coinbase_value,
            scripts: self.scripts,
            scripts_left: self.scripts_left,
        })
    }

    /// No output of the block is already unspent.
    fn check_bip30(&self) -> Result<(), ValidityError> {
        if bip30_check(self.block.height, self.chain.network()) == Bip30Check::Spared {
            return Ok(());
        }
        let coinbase = self.block.coinbase;
        let others = self.block.others.iter();
        let others = others.map(|placed| (placed.transaction, placed.identifiers.txid));
        let all = std::iter::once((coinbase, coinbase.txid())).chain(others);
        for (position, (transaction, txid)) in all.enumerate() {
            for (output_index, _) in (0..).zip(&transaction.outputs) {
                let outpoint = OutPoint { txid, output_index };
                if self.chain.has_unspent_coin(&outpoint) {
                    return Err(ValidityError::Bip30 { position });
                }
            }
        }
        Ok(())
    }

    fn connect_coinbase(&mut self, coinbase: &'check Transaction) -> Result<(), ValidityError> {
        let sigop_cost =
            u64::from(legacy_sigop_count(coinbase)).saturating_mul(WITNESS_SCALE_FACTOR);
        self.add_sigop_cost(sigop_cost)?;
        self.connected.insert(coinbase.txid(), coinbase);
        Ok(())
    }

    fn connect_transaction(
        &mut self,
        position: usize,
        placed: &PlacedTransaction<'check>,
    ) -> Result<(), ValidityError> {
        let PlacedTransaction {
            transaction,
            identifiers,
            claimed_fee,
            ..
        } = *placed;
        let mut coins = std::mem::take(&mut self.coins);
        self.read_spent_coins(position, transaction, &mut coins)?;
        let height = self.block.height.value();
        let fee_sats = check_amounts(transaction, coins.iter().map(SpentCoin::from), height)
            .map_err(|fault| ValidityError::Inputs { position, fault })?;
        let fee = Sats::new(fee_sats);
        if claimed_fee.is_some_and(|claimed| claimed > fee) {
            // The coinbase would claim too much, and nobody would know whose fee is wrong.
            let field = EntryField::Fee;
            return Err(ValidityError::WrongEntry { position, field });
        }
        self.fees = self
            .fees
            .checked_add(fee)
            .ok_or(ValidityError::ChainContext)?;
        self.check_relative_locks(position, transaction, &coins)?;
        let spent_scripts = coins.iter().map(|coin| coin.script_pubkey.as_slice());
        let legacy_count = legacy_sigop_count(transaction);
        let sigop_cost =
            transaction_sigop_cost(transaction, legacy_count, spent_scripts, self.rules).map_err(
                |error| ValidityError::Scripts {
                    position,
                    rejection: InputRejection {
                        input_index: coins.len(),
                        error,
                    },
                },
            )?;
        self.add_sigop_cost(sigop_cost)?;
        self.costs.push(TransactionCosts {
            fee,
            sigop_cost: SigopCost::new(sigop_cost),
        });
        self.verify_scripts(position, transaction, identifiers.wtxid, &coins);
        self.coins = coins;
        for input in &transaction.inputs {
            self.spent.insert(input.previous_output);
        }
        self.connected.insert(identifiers.txid, transaction);
        Ok(())
    }

    /// Runs the scripts of a transaction, or leaves them for later, unless the cache has seen them pass; a failure waits for
    /// the other rules.
    fn verify_scripts(
        &mut self,
        position: usize,
        transaction: &Transaction,
        wtxid: Wtxid,
        coins: &[Coin],
    ) {
        if self
            .scripts_of_the_block
            .known
            .have_passed(wtxid, self.rules)
        {
            self.scripts.from_cache = self.scripts.from_cache.saturating_add(1);
            return;
        }
        let mut spent_outputs = Vec::with_capacity(coins.len());
        for coin in coins {
            spent_outputs.push(SpentOutput {
                amount_sats: coin.amount_sats,
                script_pubkey: coin.script_pubkey.clone().into(),
            });
        }
        if self.scripts_of_the_block.run == ScriptsRun::Later {
            self.scripts_left.add(position, spent_outputs);
            return;
        }
        self.scripts.run = self.scripts.run.saturating_add(1);
        let verdict = verify_transaction_scripts_in_block(
            self.scripts_of_the_block.verifier,
            transaction,
            &spent_outputs,
            self.rules,
        );
        if let Err(rejection) = verdict {
            self.first_script_failure
                .get_or_insert(ValidityError::Scripts {
                    position,
                    rejection,
                });
        }
    }

    /// Puts in `coins`, in the place of those it holds, the ones a transaction spends, created earlier in the
    /// block or unspent in the chain.
    fn read_spent_coins(
        &self,
        position: usize,
        transaction: &Transaction,
        coins: &mut Vec<Coin>,
    ) -> Result<(), ValidityError> {
        coins.clear();
        for input in &transaction.inputs {
            let outpoint = input.previous_output;
            let missing = ValidityError::MissingInput { position, outpoint };
            if self.spent.contains(&outpoint) {
                return Err(missing);
            }
            let created = self.coin_of_this_block(&outpoint);
            let coin = created.or_else(|| self.chain.unspent_coin(&outpoint));
            coins.push(coin.ok_or(missing)?);
        }
        Ok(())
    }

    fn check_relative_locks(
        &self,
        position: usize,
        transaction: &Transaction,
        coins: &[Coin],
    ) -> Result<(), ValidityError> {
        if self.block.height < self.chain.network().csv_height() {
            return Ok(());
        }
        let median_time_past_at = |height| {
            let median = self.chain.median_time_past_at(BlockHeight::new(height));
            median
                .map(UnixTimeSeconds::seconds)
                .ok_or(ValidityError::ChainContext)
        };
        let spent_coins = coins.iter().map(SpentCoin::from);
        let locks = SequenceLocks::for_transaction(transaction, spent_coins, median_time_past_at)?;
        let parent_median_time_past = self
            .parent_median_time_past
            .ok_or(ValidityError::ChainContext)?;
        locks
            .check(self.block.height.value(), parent_median_time_past)
            .map_err(|fault| ValidityError::Inputs { position, fault })
    }

    fn add_sigop_cost(&mut self, cost: u64) -> Result<(), ValidityError> {
        self.sigop_cost = self
            .sigop_cost
            .checked_add(SigopCost::new(cost))
            .ok_or(ValidityError::SigopCost)?;
        if self.sigop_cost.value() > MAX_BLOCK_SIGOPS_COST {
            return Err(ValidityError::SigopCost);
        }
        Ok(())
    }

    /// The coin that a transaction connected before created at `outpoint`, unless nobody can spend
    /// it.
    fn coin_of_this_block(&self, outpoint: &OutPoint) -> Option<Coin> {
        let transaction = self.connected.get(&outpoint.txid)?;
        let output_index = usize::try_from(outpoint.output_index).ok()?;
        let output = transaction.outputs.get(output_index)?;
        if is_unspendable(&output.script_pubkey) {
            return None;
        }
        Some(Coin {
            height: self.block.height.value(),
            is_coinbase: transaction.is_coinbase(),
            amount_sats: u64::try_from(output.value.0).unwrap_or(0),
            script_pubkey: output.script_pubkey.clone(),
        })
    }

    /// The subsidy and the fees.
    fn allowed_coinbase_value(&self) -> Result<Sats, ValidityError> {
        let subsidy_sats = block_subsidy_sats(self.block.height, self.chain.network());
        Sats::new(subsidy_sats)
            .checked_add(self.fees)
            .ok_or(ValidityError::ChainContext)
    }

    /// The coinbase claims `allowed` at most.
    fn check_coinbase_amount(&self, allowed: Sats) -> Result<(), ValidityError> {
        let mut claimed = Sats::ZERO;
        for output in &self.block.coinbase.outputs {
            let value = Sats::new(u64::try_from(output.value.0).unwrap_or(0));
            claimed = claimed
                .checked_add(value)
                .ok_or(ValidityError::ChainContext)?;
        }
        if claimed > allowed {
            return Err(ValidityError::CoinbaseAmount { claimed, allowed });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_consensus::{AncestorHeader, HeaderAncestry, NetworkParameters};
    use bitcoin2050_primitives::{BlockHash, BlockHeader, MerkleRoot, TransactionInput, Witness};
    use bitcoin2050_validation::chain::ChainTip;
    use bitcoin2050_validation::verify::TransactionVerifyFault;

    use super::*;
    use crate::script_checks::ScriptExecutionCache;

    /// The first block of mainnet under the relative locks (BIP68).
    const FIRST_LOCKED_HEIGHT: u32 = 419_328;
    /// A lock of ten blocks.
    const TEN_BLOCKS_SEQUENCE: u32 = 10;

    /// Mainnet up to a height, its blocks ten minutes apart.
    struct MainnetUpTo(u32);

    impl HeaderAncestry for MainnetUpTo {
        fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
            let is_known = height.value() <= self.0;
            is_known.then(|| AncestorHeader {
                time: 1_231_006_505 + height.value() * 600,
                bits: 0x1d00_ffff,
            })
        }
    }

    impl TemplateChain for MainnetUpTo {
        fn network(&self) -> &'static NetworkParameters {
            &NetworkParameters::MAINNET
        }

        fn tip(&self) -> ChainTip {
            ChainTip {
                height: self.0,
                block_hash: BlockHash::default(),
            }
        }

        fn version_at(&self, _height: BlockHeight) -> Option<i32> {
            None
        }

        fn unspent_coin(&self, _outpoint: &OutPoint) -> Option<Coin> {
            None
        }
    }

    /// The verdict on a coin of the block before, spent in the block at `height` by an input that waits
    /// ten blocks.
    fn verdict_at(height: u32) -> Result<(), ValidityError> {
        let chain = MainnetUpTo(height - 1);
        let waiting = Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint::NULL,
                script_sig: Vec::new(),
                sequence: TEN_BLOCKS_SEQUENCE,
                witness: Witness::default(),
            }],
            outputs: Vec::new(),
            lock_time: 0,
        };
        let header = BlockHeader {
            version: 4,
            previous_block_hash: BlockHash::default(),
            merkle_root: MerkleRoot::default(),
            time: 0,
            bits: 0,
            nonce: 0,
        };
        let coin = Coin {
            height: height - 1,
            is_coinbase: false,
            amount_sats: 1,
            script_pubkey: Vec::new().into(),
        };
        let others = std::iter::once(&waiting);
        let block = BlockForm::made_by_anyone(&header, BlockHeight::new(height), &waiting, others);
        let (cache, verifier) = (ScriptExecutionCache::new(), SignatureVerifier::new());
        let scripts = ScriptsOfTheBlock {
            known: &cache,
            verifier: &verifier,
            run: ScriptsRun::AtOnce,
        };
        Connection::new(&chain, scripts, &block).check_relative_locks(1, &waiting, &[coin])
    }

    /// The rule starts with one block: that block follows it, and the one before does not.
    #[test]
    fn derived_the_relative_locks_start_at_their_height_on_mainnet() {
        let kept_waiting = ValidityError::Inputs {
            position: 1,
            fault: TransactionVerifyFault::SequenceLocked {
                last_locked_height: i64::from(FIRST_LOCKED_HEIGHT) + 8,
                last_locked_time: -1,
            },
        };

        assert_eq!(verdict_at(FIRST_LOCKED_HEIGHT - 1), Ok(()));
        assert_eq!(verdict_at(FIRST_LOCKED_HEIGHT), Err(kept_waiting));
    }
}

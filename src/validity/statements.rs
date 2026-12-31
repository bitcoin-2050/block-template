// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a template says of its block, compared with what the block is.
//!
//! Mining software reads these values and not the block: a wrong txid gives it a wrong Merkle root,
//! wrong fees a coinbase that claims too much.

use bitcoin2050_consensus::BlockHeight;
use bitcoin2050_primitives::TransactionEncoding;

use super::block_form::{BlockForm, PlacedTransaction};
use super::connection::{ConnectedBlock, TransactionCosts};
use super::rules::reserved_value_of;
use super::{EntryField, TemplateField, ValidityError};
use crate::chain::TemplateChain;
use crate::coinbase::{WITNESS_RESERVED_VALUE, commitment_script_of};
use crate::header::minimum_time_after;
use crate::mempool::MempoolEntry;
use crate::template::BlockTemplate;
use crate::units::{SigopCost, WeightUnits};

/// Everything `template` says, against its valid block in `block` and `connected`.
pub(super) fn check_statements<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    template: &BlockTemplate,
    block: &BlockForm<'_>,
    connected: &ConnectedBlock,
) -> Result<(), ValidityError> {
    let facts = block.others.iter().zip(&connected.costs);
    for (position, (entry, (placed, costs))) in (1..).zip(template.transactions.iter().zip(facts)) {
        if let Some(field) = wrong_field_of_entry(entry, placed, *costs) {
            return Err(ValidityError::WrongEntry { position, field });
        }
    }
    let minimum_time =
        minimum_time_after(chain.network(), BlockHeight::new(chain.tip().height), chain)
            .map_err(|_lacking_header| ValidityError::ChainContext)?;
    if template.minimum_time != minimum_time {
        return Err(ValidityError::WrongField(TemplateField::MinimumTime));
    }
    match wrong_field_of_template(template, block, connected) {
        Some(field) => Err(ValidityError::WrongField(field)),
        None => Ok(()),
    }
}

/// The first value of `entry` that is not that of its transaction.
fn wrong_field_of_entry(
    entry: &MempoolEntry,
    placed: &PlacedTransaction<'_>,
    costs: TransactionCosts,
) -> Option<EntryField> {
    if entry.identifiers != placed.identifiers {
        return Some(EntryField::Identifiers);
    }
    if entry.weight != placed.weight {
        return Some(EntryField::Weight);
    }
    if entry.fee != costs.fee {
        return Some(EntryField::Fee);
    }
    if entry.sigop_cost != costs.sigop_cost {
        return Some(EntryField::SigopCost);
    }
    let raw_bytes = placed.transaction.encode(TransactionEncoding::WithWitness);
    if *entry.raw_bytes != raw_bytes {
        return Some(EntryField::RawBytes);
    }
    None
}

/// The first value of `template` that is not that of its block.
fn wrong_field_of_template(
    template: &BlockTemplate,
    block: &BlockForm<'_>,
    connected: &ConnectedBlock,
) -> Option<TemplateField> {
    if template.fees != connected.fees {
        return Some(TemplateField::Fees);
    }
    if template.coinbase_value != connected.coinbase_value {
        return Some(TemplateField::CoinbaseValue);
    }
    let reserved_value = reserved_value_of(block.coinbase).unwrap_or(WITNESS_RESERVED_VALUE);
    let commitment_script = commitment_script_of(block.other_identifiers(), &reserved_value);
    if template.witness_commitment_script != commitment_script {
        return Some(TemplateField::WitnessCommitmentScript);
    }
    // Whoever chose the transactions kept what it wanted for the coinbase: no less than their sum.
    if template.selection_weight < weight_sum(block) {
        return Some(TemplateField::SelectionWeight);
    }
    if template.selection_sigop_cost < sigop_cost_sum(connected) {
        return Some(TemplateField::SelectionSigopCost);
    }
    None
}

/// The weight of the transactions after the first one, within the limit of a block.
fn weight_sum(block: &BlockForm<'_>) -> WeightUnits {
    let weights = block.others.iter().map(|placed| placed.weight.value());
    WeightUnits::new(weights.sum())
}

/// The cost of the signature operations of the transactions after the first one, within the limit
/// of a block.
fn sigop_cost_sum(connected: &ConnectedBlock) -> SigopCost {
    let costs = connected.costs.iter().map(|costs| costs.sigop_cost.value());
    SigopCost::new(costs.sum())
}

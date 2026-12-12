//! Preserve the existing partition/script/input ordering using bounded sort runs.

use super::*;
use crate::external_sort::{read_record, reader, Limits, Scratch, Sorter};

#[cfg(test)]
mod tests;

/// DB V2 form of [`visit_keyed`], kept for the differential tests.
#[cfg(test)]
pub(super) fn visit(
    input: &Path,
    output: &Path,
    options: &UtxoChunkBuildOptions,
    emit: impl FnMut([u8; SCRIPT_HASH_SIZE], usize, Vec<ShortenedEntry>) -> Result<(), PipelineError>,
) -> Result<u64, PipelineError> {
    visit_with_limits(input, output, options, Limits::default(), emit)
}

#[cfg(test)]
fn visit_with_limits(
    input: &Path,
    output: &Path,
    options: &UtxoChunkBuildOptions,
    limits: Limits,
    emit: impl FnMut([u8; SCRIPT_HASH_SIZE], usize, Vec<ShortenedEntry>) -> Result<(), PipelineError>,
) -> Result<u64, PipelineError> {
    visit_keyed_with_limits::<SCRIPT_HASH_SIZE, GROUP_SORT_RECORD_SIZE>(
        input, output, options, limits, emit,
    )
}

/// Visit the script groups of a flat UTXO set with `K`-byte script keys.
/// `R` is the sort record: partition(1), script(`K`), input ordinal(8),
/// shortened entry(48). It is 77 bytes for DB V2 and 89 for DB V3.
pub(super) fn visit_keyed<const K: usize, const R: usize>(
    input: &Path,
    output: &Path,
    options: &UtxoChunkBuildOptions,
    emit: impl FnMut([u8; K], usize, Vec<ShortenedEntry>) -> Result<(), PipelineError>,
) -> Result<u64, PipelineError> {
    visit_keyed_with_limits::<K, R>(input, output, options, Limits::default(), emit)
}

fn visit_keyed_with_limits<const K: usize, const R: usize>(
    input: &Path,
    output: &Path,
    options: &UtxoChunkBuildOptions,
    limits: Limits,
    mut emit: impl FnMut([u8; K], usize, Vec<ShortenedEntry>) -> Result<(), PipelineError>,
) -> Result<u64, PipelineError> {
    assert_eq!(R, 1 + K + 8 + 48, "sort record does not fit the script key");
    // Field offsets in the sort record.
    let ordinal_at = 1 + K;
    let txid_at = ordinal_at + 8;
    let vout_at = txid_at + 32;
    let amount_at = vout_at + 4;
    let height_at = amount_at + 8;
    let scratch = Scratch::new(output)?;
    let mut sorter = Sorter::<R>::new(&scratch.0, "groups", limits);
    let mut dust_skipped = 0;
    for (ordinal, entry) in FlatEntryIter::<K>::open(input)?.enumerate() {
        let entry = entry?;
        if entry.amount <= options.dust_threshold_sats {
            dust_skipped += 1;
            continue;
        }
        let mut record = [0; R];
        record[0] = (entry.script_hash[0] as usize % options.partitions) as u8;
        record[1..ordinal_at].copy_from_slice(&entry.script_hash);
        // Equal-height entries must reach the existing unstable sort in their
        // original input order, not an incidental order from the merge passes.
        record[ordinal_at..txid_at].copy_from_slice(&(ordinal as u64).to_be_bytes());
        record[txid_at..vout_at].copy_from_slice(&entry.txid);
        record[vout_at..amount_at].copy_from_slice(&entry.vout.to_le_bytes());
        record[amount_at..height_at].copy_from_slice(&entry.amount.to_le_bytes());
        record[height_at..R].copy_from_slice(&entry.height.to_le_bytes());
        sorter.push(record)?;
    }
    let sorted = sorter.finish()?;
    let mut input = reader(&sorted)?;
    let mut next = read_record::<R>(&mut input)?;
    while let Some(first) = next {
        let mut entries = Vec::new();
        let mut count = 0;
        while let Some(record) = next {
            if record[..ordinal_at] != first[..ordinal_at] {
                break;
            }
            count += 1;
            if count <= options.max_utxos_per_spk {
                entries.push(ShortenedEntry {
                    txid: record[txid_at..vout_at].try_into().unwrap(),
                    vout: u32::from_le_bytes(record[vout_at..amount_at].try_into().unwrap()),
                    amount: u64::from_le_bytes(record[amount_at..height_at].try_into().unwrap()),
                    height: u32::from_le_bytes(record[height_at..R].try_into().unwrap()),
                });
            } else {
                // Keep counting whales without accumulating their UTXOs.
                entries.clear();
            }
            next = read_record::<R>(&mut input)?;
        }
        emit(first[1..ordinal_at].try_into().unwrap(), count, entries)?;
    }
    Ok(dust_skipped)
}

//! Snapshot set-diff using external sorts, independent of input order and run size.

use super::*;
use std::cmp::Ordering;
use std::fs;
use std::io::BufRead;

use crate::external_sort::{read_record, reader, writer, Limits, Scratch, Sorter};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v3;

// Numeric sort fields use big endian; the output retains the legacy varints.
// `K` is the script key width: 20 bytes in DB V2, 32 in DB V3.
// Outpoint (`COIN` = 52 + K): txid(32), vout(4), input ordinal(8),
// script hash(K), amount(8).
// Change (`CHANGE` = K + 45): script hash(K), spent/new(1), txid(32),
// vout(4), amount(8).
// Per-script count (K + 16): script hash(K), spent(8), created(8).
const COIN_V2: usize = 72;
const CHANGE_V2: usize = 65;
const COIN_V3: usize = 84;
const CHANGE_V3: usize = 77;

pub(super) fn build(
    from_path: &Path,
    to_path: &Path,
    output: &Path,
    options: &DeltaBuildOptions,
) -> Result<DeltaBuildReport, PipelineError> {
    build_keyed::<SCRIPT_HASH_SIZE, COIN_V2, CHANGE_V2>(
        from_path,
        to_path,
        output,
        options,
        Limits::default(),
    )
}

pub(super) fn build_v3(
    from_path: &Path,
    to_path: &Path,
    output: &Path,
    options: &DeltaBuildOptions,
) -> Result<DeltaBuildReport, PipelineError> {
    build_keyed::<SCRIPT_HASH_SIZE_V3, COIN_V3, CHANGE_V3>(
        from_path,
        to_path,
        output,
        options,
        Limits::default(),
    )
}

/// DB V2 form of [`build_keyed`], kept for the differential tests.
#[cfg(test)]
fn build_with_limits(
    from_path: &Path,
    to_path: &Path,
    output: &Path,
    options: &DeltaBuildOptions,
    limits: Limits,
) -> Result<DeltaBuildReport, PipelineError> {
    build_keyed::<SCRIPT_HASH_SIZE, COIN_V2, CHANGE_V2>(from_path, to_path, output, options, limits)
}

fn build_keyed<const K: usize, const COIN: usize, const CHANGE: usize>(
    from_path: &Path,
    to_path: &Path,
    output: &Path,
    options: &DeltaBuildOptions,
    limits: Limits,
) -> Result<DeltaBuildReport, PipelineError> {
    assert_eq!(COIN, 52 + K, "outpoint record does not fit the script key");
    assert_eq!(CHANGE, K + 45, "change record does not fit the script key");
    let from_entries = entry_count::<K>(from_path)?;
    let to_entries = entry_count::<K>(to_path)?;
    let scratch = Scratch::new(output)?;
    let from_sorted = sort_snapshot::<K, COIN>(from_path, &scratch.0, "from", limits)?;
    let to_sorted = sort_snapshot::<K, COIN>(to_path, &scratch.0, "to", limits)?;
    let mut from = reader(&from_sorted)?;
    let mut to = reader(&to_sorted)?;
    let mut previous_from = None;
    let mut a = next_from::<COIN>(&mut from, &mut previous_from, from_path)?;
    let mut b = read_record::<COIN>(&mut to)?;
    let mut changes = Sorter::<CHANGE>::new(&scratch.0, "changes", limits);
    let mut report = DeltaBuildReport {
        from_entries,
        to_entries,
        unchanged_entries: 0,
        spent_entries: 0,
        created_entries: 0,
        dust_created_skipped: 0,
        scripts_changed: 0,
        grouped_file_bytes: 0,
    };
    while a.is_some() || b.is_some() {
        let order = match (&a, &b) {
            (Some(a), Some(b)) => a[..36].cmp(&b[..36]),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => unreachable!(),
        };
        match order {
            Ordering::Less => {
                changes.push(change::<K, COIN, CHANGE>(a.as_ref().unwrap(), false))?;
                report.spent_entries += 1;
                a = next_from::<COIN>(&mut from, &mut previous_from, from_path)?;
            }
            Ordering::Greater => {
                let coin = b.as_ref().unwrap();
                let amount = u64::from_be_bytes(coin[44 + K..COIN].try_into().unwrap());
                if amount <= options.dust_threshold_sats {
                    report.dust_created_skipped += 1;
                } else {
                    changes.push(change::<K, COIN, CHANGE>(coin, true))?;
                    report.created_entries += 1;
                }
                b = read_record::<COIN>(&mut to)?;
            }
            Ordering::Equal => {
                report.unchanged_entries += 1;
                a = next_from::<COIN>(&mut from, &mut previous_from, from_path)?;
                b = read_record::<COIN>(&mut to)?;
            }
        }
    }
    drop((from, to));
    fs::remove_file(from_sorted)?;
    fs::remove_file(to_sorted)?;
    let sorted_changes = changes.finish()?;
    let counts = scratch.0.join("counts");
    report.scripts_changed = count_scripts::<K, CHANGE>(&sorted_changes, &counts, output)?;
    write_grouped::<K, CHANGE>(
        &sorted_changes,
        &counts,
        output,
        report.scripts_changed as u32,
    )?;
    report.grouped_file_bytes = fs::metadata(output)?.len();
    Ok(report)
}

fn entry_count<const K: usize>(path: &Path) -> Result<u64, PipelineError> {
    let bytes = fs::metadata(path)?.len();
    if bytes % flat_entry_size::<K>() as u64 != 0 {
        return Err(flat_size_error::<K>(bytes));
    }
    Ok(bytes / flat_entry_size::<K>() as u64)
}

/// [`read_record`] for a record whose width is not a const: `Ok(false)` at
/// the end of the input, an error for a partial record.
fn read_exact_or_eof(input: &mut impl BufRead, record: &mut [u8]) -> io::Result<bool> {
    if input.fill_buf()?.is_empty() {
        return Ok(false);
    }
    input.read_exact(record)?;
    Ok(true)
}

fn sort_snapshot<const K: usize, const COIN: usize>(
    path: &Path,
    dir: &Path,
    prefix: &'static str,
    limits: Limits,
) -> Result<PathBuf, PipelineError> {
    let mut input = reader(path)?;
    let mut sorter = Sorter::<COIN>::new(dir, prefix, limits);
    let mut ordinal = 0u64;
    // Flat record: script hash(K), txid(32), vout(4), amount(8), height(4).
    let mut flat = vec![0u8; flat_entry_size::<K>()];
    while read_exact_or_eof(&mut input, &mut flat)? {
        let mut coin = [0; COIN];
        coin[..32].copy_from_slice(&flat[K..K + 32]);
        coin[32..36].copy_from_slice(
            &u32::from_le_bytes(flat[K + 32..K + 36].try_into().unwrap()).to_be_bytes(),
        );
        // Preserve the old first-match behavior even for duplicate target outpoints.
        coin[36..44].copy_from_slice(&ordinal.to_be_bytes());
        coin[44..44 + K].copy_from_slice(&flat[..K]);
        coin[44 + K..COIN].copy_from_slice(
            &u64::from_le_bytes(flat[K + 36..K + 44].try_into().unwrap()).to_be_bytes(),
        );
        sorter.push(coin)?;
        ordinal += 1;
    }
    Ok(sorter.finish()?)
}

fn next_from<const COIN: usize>(
    input: &mut BufReader<File>,
    previous: &mut Option<[u8; 36]>,
    path: &Path,
) -> Result<Option<[u8; COIN]>, PipelineError> {
    let coin = read_record::<COIN>(input)?;
    if let Some(coin) = &coin {
        let key: [u8; 36] = coin[..36].try_into().unwrap();
        if previous.as_ref() == Some(&key) {
            return Err(PipelineError::InvalidDeltaFormat {
                path: path.to_path_buf(),
                reason: format!(
                    "duplicate outpoint {}:{}",
                    hex::encode(&key[..32]),
                    u32::from_be_bytes(key[32..36].try_into().unwrap())
                ),
            });
        }
        *previous = Some(key);
    }
    Ok(coin)
}

fn change<const K: usize, const COIN: usize, const CHANGE: usize>(
    coin: &[u8; COIN],
    created: bool,
) -> [u8; CHANGE] {
    let mut record = [0; CHANGE];
    record[..K].copy_from_slice(&coin[44..44 + K]);
    record[K] = u8::from(created);
    record[K + 1..K + 37].copy_from_slice(&coin[..36]);
    if created {
        record[K + 37..CHANGE].copy_from_slice(&coin[44 + K..COIN]);
    }
    record
}

fn count_scripts<const K: usize, const CHANGE: usize>(
    changes: &Path,
    counts: &Path,
    output: &Path,
) -> Result<u64, PipelineError> {
    let mut input = reader(changes)?;
    let mut counts = writer(counts)?;
    let mut next = read_record::<CHANGE>(&mut input)?;
    let mut scripts = 0u64;
    while let Some(first) = next {
        let script = &first[..K];
        let mut spent = 0u64;
        let mut created = 0u64;
        while let Some(record) = next {
            if &record[..K] != script {
                break;
            }
            if record[K] == 0 {
                spent += 1;
            } else {
                created += 1;
            }
            next = read_record::<CHANGE>(&mut input)?;
        }
        counts.write_all(script)?;
        counts.write_all(&spent.to_le_bytes())?;
        counts.write_all(&created.to_le_bytes())?;
        scripts += 1;
        if scripts > u32::MAX as u64 {
            return Err(PipelineError::InvalidDeltaFormat {
                path: output.to_path_buf(),
                reason: format!("too many changed scripts: {scripts}"),
            });
        }
    }
    counts.flush()?;
    Ok(scripts)
}

fn write_grouped<const K: usize, const CHANGE: usize>(
    changes: &Path,
    counts: &Path,
    output: &Path,
    scripts: u32,
) -> Result<(), PipelineError> {
    let mut input = reader(changes)?;
    let mut counts = reader(counts)?;
    let mut output = writer(output)?;
    output.write_all(&scripts.to_le_bytes())?;
    let mut group = vec![0u8; K + 16];
    while read_exact_or_eof(&mut counts, &mut group)? {
        output.write_all(&group[..K])?;
        let spent = u64::from_le_bytes(group[K..K + 8].try_into().unwrap());
        let created = u64::from_le_bytes(group[K + 8..K + 16].try_into().unwrap());
        for (count, is_new) in [(spent, false), (created, true)] {
            write_varint_to_writer(&mut output, count)?;
            for _ in 0..count {
                let mut record = [0; CHANGE];
                input.read_exact(&mut record)?;
                output.write_all(&record[K + 1..K + 33])?;
                write_varint_to_writer(
                    &mut output,
                    u32::from_be_bytes(record[K + 33..K + 37].try_into().unwrap()) as u64,
                )?;
                if is_new {
                    write_varint_to_writer(
                        &mut output,
                        u64::from_be_bytes(record[K + 37..CHANGE].try_into().unwrap()),
                    )?;
                }
            }
        }
    }
    output.flush()?;
    Ok(())
}

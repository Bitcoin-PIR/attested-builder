//! DB V3 deltas: 32-byte script keys in the flat inputs, the grouped delta
//! and the INDEX records.

use super::*;
use std::collections::BTreeMap;
use std::io::Cursor;

type Key = [u8; SCRIPT_HASH_SIZE_V3];
type Coin = FlatEntry<SCRIPT_HASH_SIZE_V3>;
type Outpoint = ([u8; 32], u32);
type Group = (Vec<Outpoint>, Vec<([u8; 32], u32, u64)>);

// In-memory reference, with no sorting or record decoding shared with the
// disk pipeline.
fn reference(from: &[Coin], to: &[Coin], dust: u64) -> (Vec<u8>, DeltaBuildReport) {
    let mut old = BTreeMap::new();
    for coin in from {
        assert!(old
            .insert((coin.txid, coin.vout), coin.script_hash)
            .is_none());
    }
    let mut groups: BTreeMap<Key, Group> = BTreeMap::new();
    let mut report = DeltaBuildReport {
        from_entries: from.len() as u64,
        to_entries: to.len() as u64,
        unchanged_entries: 0,
        spent_entries: 0,
        created_entries: 0,
        dust_created_skipped: 0,
        scripts_changed: 0,
        grouped_file_bytes: 0,
    };
    for coin in to {
        if old.remove(&(coin.txid, coin.vout)).is_some() {
            report.unchanged_entries += 1;
        } else if coin.amount <= dust {
            report.dust_created_skipped += 1;
        } else {
            groups
                .entry(coin.script_hash)
                .or_default()
                .1
                .push((coin.txid, coin.vout, coin.amount));
            report.created_entries += 1;
        }
    }
    report.spent_entries = old.len() as u64;
    for (key, script) in old {
        groups.entry(script).or_default().0.push(key);
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(groups.len() as u32).to_le_bytes());
    for (script, (spent, created)) in &mut groups {
        spent.sort_unstable();
        created.sort_unstable();
        bytes.extend_from_slice(script);
        write_varint(&mut bytes, spent.len() as u64);
        for (txid, vout) in spent {
            bytes.extend_from_slice(txid);
            write_varint(&mut bytes, *vout as u64);
        }
        write_varint(&mut bytes, created.len() as u64);
        for (txid, vout, amount) in created {
            bytes.extend_from_slice(txid);
            write_varint(&mut bytes, *vout as u64);
            write_varint(&mut bytes, *amount);
        }
    }
    report.scripts_changed = groups.len() as u64;
    report.grouped_file_bytes = bytes.len() as u64;
    (bytes, report)
}

fn write_flat(path: &Path, coins: &[Coin]) {
    let mut bytes = Vec::new();
    for coin in coins {
        bytes.extend_from_slice(&coin.script_hash);
        bytes.extend_from_slice(&coin.txid);
        bytes.extend_from_slice(&coin.vout.to_le_bytes());
        bytes.extend_from_slice(&coin.amount.to_le_bytes());
        bytes.extend_from_slice(&coin.height.to_le_bytes());
    }
    record_schema_marker(path).unwrap();
    fs::write(path, bytes).unwrap();
}

fn key(i: u32) -> Key {
    // Keys that agree in their first 20 bytes and differ after them: a
    // 20-byte reading would merge them.
    let mut key = [(i % 7) as u8; SCRIPT_HASH_SIZE_V3];
    key[31] = (i % 3) as u8;
    key
}

fn sample(i: u32) -> Coin {
    let mut txid = [0x81; 32];
    txid[..4].copy_from_slice(&(i / 5).to_le_bytes());
    FlatEntry {
        script_hash: key(i),
        txid,
        vout: [0, 127, 128, 256, u32::MAX][(i % 5) as usize],
        amount: [0, 576, 577, 1000, u64::MAX][(i % 5) as usize],
        height: i,
    }
}

fn fixture(label: &str) -> Scratch {
    let path = std::env::temp_dir().join(format!(
        "bpir-delta-v3-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    Scratch(path)
}

#[test]
fn db_v3_external_sort_matches_the_in_memory_set_diff() {
    let fixture = fixture("sort");
    let from_path = fixture.0.join("from.bin");
    let to_path = fixture.0.join("to.bin");
    let from: Vec<_> = (0..127).map(|i| sample(i * 37 % 127)).collect();
    let to: Vec<_> = (64..191).rev().map(sample).collect();
    let mut whale_from = from.clone();
    let mut whale_to = to.clone();
    for coin in whale_from.iter_mut().chain(&mut whale_to) {
        coin.script_hash = [0; SCRIPT_HASH_SIZE_V3];
    }
    // A target outpoint listed more than once: the first match is unchanged,
    // the others are created.
    let mut duplicate_to = vec![sample(1), sample(1), sample(1)];
    duplicate_to[0].amount = u64::MAX;
    duplicate_to[0].script_hash = [255; SCRIPT_HASH_SIZE_V3];
    duplicate_to[1].amount = 577;
    duplicate_to[2].amount = 576;
    let cases = [
        (vec![], vec![]),
        (from.clone(), vec![]),
        (vec![], to.clone()),
        (from.clone(), from.iter().cloned().rev().collect()),
        (from.clone(), to.clone()),
        (whale_from, whale_to),
        (vec![sample(1)], duplicate_to),
    ];
    for (case, (from, to)) in cases.into_iter().enumerate() {
        for dust in [0, 576, u64::MAX] {
            let (expected, expected_report) = reference(&from, &to, dust);
            write_flat(&from_path, &from);
            write_flat(&to_path, &to);
            for (run, limits) in [
                // Two outpoint records, or two change records, per run.
                Limits {
                    run_bytes: 168,
                    fan_in: 2,
                },
                Limits {
                    run_bytes: 840,
                    fan_in: 3,
                },
                Limits::default(),
            ]
            .into_iter()
            .enumerate()
            {
                let output = fixture.0.join(format!("case-{case}-{dust}-{run}"));
                let report = build_keyed::<SCRIPT_HASH_SIZE_V3, COIN_V3, CHANGE_V3>(
                    &from_path,
                    &to_path,
                    &output,
                    &DeltaBuildOptions {
                        dust_threshold_sats: dust,
                    },
                    limits,
                )
                .unwrap();
                assert_eq!(report, expected_report, "case {case}, run {run}");
                assert_eq!(
                    fs::read(&output).unwrap(),
                    expected,
                    "case {case}, run {run}"
                );
                assert!(!output
                    .with_file_name(format!(
                        "{}.sort",
                        output.file_name().unwrap().to_str().unwrap()
                    ))
                    .exists());
            }
        }
    }
    // Keys that differ only after byte 20 stay separate scripts.
    let (expected, _) = reference(&from, &to, 576);
    let scripts = u32::from_le_bytes(expected[..4].try_into().unwrap());
    assert_eq!(scripts, 21);

    // A duplicate source outpoint is rejected.
    let mut duplicate_from = from.clone();
    duplicate_from.push(from[0].clone());
    write_flat(&from_path, &duplicate_from);
    write_flat(&to_path, &to);
    let output = fixture.0.join("duplicate-source");
    assert!(matches!(
        build_keyed::<SCRIPT_HASH_SIZE_V3, COIN_V3, CHANGE_V3>(
            &from_path,
            &to_path,
            &output,
            &DeltaBuildOptions::default(),
            Limits {
                run_bytes: 168,
                fan_in: 2
            }
        ),
        Err(PipelineError::InvalidDeltaFormat { .. })
    ));
    assert!(!output.exists());

    assert!(!fixture.0.join("duplicate-source.sort").exists());

    // The public path preserves existing output and cleans up on invalid input.
    write_flat(&from_path, &from);
    fs::write(&output, b"keep").unwrap();
    assert!(matches!(
        build_grouped_delta_from_flat_sets(
            &from_path,
            &to_path,
            &output,
            &DeltaBuildOptions::default()
        ),
        Err(PipelineError::OutputExists(_))
    ));
    assert_eq!(fs::read(&output).unwrap(), b"keep");
    fs::remove_file(&output).unwrap();
    fs::write(&from_path, [0; FLAT_UTXO_ENTRY_SIZE_V3 - 1]).unwrap();
    assert!(matches!(
        build_grouped_delta_from_flat_sets(
            &from_path,
            &to_path,
            &output,
            &DeltaBuildOptions::default()
        ),
        Err(PipelineError::InvalidRecordFileSize { .. })
    ));
    assert!(!output.exists());
    assert!(!temp_path(&output).exists());
    write_flat(&from_path, &from);
    let scratch_path = PathBuf::from(format!("{}.sort", temp_path(&output).display()));
    fs::create_dir(&scratch_path).unwrap();
    fs::write(scratch_path.join("keep"), b"keep").unwrap();
    assert!(build_grouped_delta_from_flat_sets(
        &from_path,
        &to_path,
        &output,
        &DeltaBuildOptions::default()
    )
    .is_err());
    assert_eq!(fs::read(scratch_path.join("keep")).unwrap(), b"keep");

    // A partial temporary record is an error, not silent EOF.
    assert!(read_record::<COIN_V3>(&mut Cursor::new(vec![0; COIN_V3 - 1])).is_err());
    let mut partial = [0u8; 48];
    assert!(read_exact_or_eof(&mut Cursor::new(vec![0; 47]), &mut partial).is_err());
    assert!(!read_exact_or_eof(&mut Cursor::new(Vec::<u8>::new()), &mut partial).unwrap());
    assert!(read_exact_or_eof(&mut Cursor::new(vec![7; 48]), &mut partial).unwrap());
    assert_eq!(partial, [7; 48]);
}

#[test]
fn db_v3_delta_stages_are_marked_and_refuse_unmarked_inputs() {
    let fixture = fixture("stages");
    let dir = &fixture.0;
    let from: Vec<_> = (0..127).map(|i| sample(i * 37 % 127)).collect();
    let to: Vec<_> = (64..191).rev().map(sample).collect();
    let from_path = dir.join("from_utxo_set.bin");
    let to_path = dir.join("to_utxo_set.bin");
    write_flat(&from_path, &from);
    write_flat(&to_path, &to);
    let (expected, expected_report) = reference(&from, &to, DUST_THRESHOLD_SATS);
    let mismatch = |result: Result<(), PipelineError>, what: &str| {
        let err = result.expect_err(what);
        assert!(
            matches!(err, PipelineError::SchemaMismatch { .. }),
            "{what}: {err}"
        );
    };

    // Grouped delta: both inputs must be DB V3; the output is marked.
    let grouped = dir.join(DELTA_GROUPED_FILENAME);
    let unmarked = dir.join("unmarked.bin");
    fs::copy(&to_path, &unmarked).unwrap();
    for (a, b) in [(&unmarked, &to_path), (&from_path, &unmarked)] {
        mismatch(
            build_grouped_delta_from_flat_sets(a, b, &grouped, &Default::default()).map(drop),
            "set-diff of an unmarked flat file",
        );
    }
    assert!(!grouped.exists());
    assert!(!schema_marker_path(&grouped).exists());
    let report =
        build_grouped_delta_from_flat_sets(&from_path, &to_path, &grouped, &Default::default())
            .unwrap();
    assert_eq!(report, expected_report);
    assert_eq!(fs::read(&grouped).unwrap(), expected);
    assert_eq!(fs::read(schema_marker_path(&grouped)).unwrap(), b"3\n");
    // A truncated flat file is reported with the DB V3 record size.
    let short = dir.join("short.bin");
    record_schema_marker(&short).unwrap();
    fs::write(&short, [0; 68]).unwrap();
    assert!(matches!(
        build_grouped_delta_from_flat_sets(
            &short,
            &to_path,
            dir.join("short-delta.bin"),
            &Default::default()
        ),
        Err(PipelineError::InvalidRecordFileSize {
            bytes: 68,
            record_size: 80,
            ..
        })
    ));
    assert!(!schema_marker_path(dir.join("short-delta.bin")).exists());

    // Chunks and INDEX records.
    let chunks = dir.join(UTXO_CHUNKS_FILENAME);
    let index = dir.join(UTXO_CHUNKS_INDEX_FILENAME);
    let chunk_report = build_delta_chunks(&grouped, &chunks, &index).unwrap();
    assert_eq!(chunk_report.scripts, expected_report.scripts_changed);
    assert_eq!(chunk_report.index_entries, expected_report.scripts_changed);
    assert_eq!(
        chunk_report.index_file_bytes,
        expected_report.scripts_changed * INDEX_RECORD_SIZE_V3 as u64
    );
    assert_eq!(fs::read(schema_marker_path(&index)).unwrap(), b"3\n");
    // Every INDEX record is a 32-byte key of the grouped delta, in its order,
    // and its chunks hold that script's delta body, zero padded.
    let index_bytes = fs::read(&index).unwrap();
    let chunk_bytes = fs::read(&chunks).unwrap();
    assert_eq!(index_bytes.len() as u64, chunk_report.index_file_bytes);
    let mut pos = 4;
    let mut next_chunk = 0u32;
    for record in index_bytes.chunks_exact(INDEX_RECORD_SIZE_V3) {
        let (script, body) = read_delta_group_body(&expected, &mut pos, &grouped).unwrap();
        assert_eq!(&record[..32], script);
        assert_eq!(
            u32::from_le_bytes(record[32..36].try_into().unwrap()),
            next_chunk
        );
        let chunk_count = record[36] as usize;
        assert_eq!(chunk_count, body.len().div_ceil(CHUNK_SIZE));
        let stored = &chunk_bytes[next_chunk as usize * CHUNK_SIZE..][..chunk_count * CHUNK_SIZE];
        assert_eq!(&stored[..body.len()], body);
        assert!(stored[body.len()..].iter().all(|&b| b == 0));
        next_chunk += chunk_count as u32;
    }
    assert_eq!(pos, expected.len());
    assert_eq!(chunk_bytes.len(), next_chunk as usize * CHUNK_SIZE);

    // Onion packing: 39-byte records, a 256-byte path area left zero.
    let onion = dir.join("onion");
    let entry_size = ONION_MERKLE_PATH_BYTES + 64;
    let pack = build_delta_onion_pack(
        &grouped,
        &onion,
        &OnionPackOptions {
            entry_size,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(pack.scripts, expected_report.scripts_changed);
    assert_eq!(pack.whale_spks_excluded, 0);
    assert_eq!(
        pack.index_file_bytes,
        pack.scripts * ONION_INDEX_RECORD_SIZE_V3 as u64
    );
    assert_eq!(
        fs::read(schema_marker_path(onion.join(ONION_INDEX_FILENAME))).unwrap(),
        b"3\n"
    );
    let packed = fs::read(onion.join(ONION_PACKED_ENTRIES_FILENAME)).unwrap();
    assert_eq!(packed.len() as u64, pack.onion_entries * entry_size as u64);
    assert!(packed
        .chunks_exact(entry_size)
        .all(|entry| entry[64..].iter().all(|&b| b == 0)));
    // The whale limit is 255 payloads, not 255 whole bins: with a payload of
    // `p` bytes a script is a whale when its delta is longer than 255 * p.
    // Half of the coins go to one script, so its delta is the long one.
    let heavy = |coins: &[Coin]| -> Vec<Coin> {
        coins
            .iter()
            .cloned()
            .map(|mut coin| {
                if coin.height % 2 == 0 {
                    coin.script_hash = [9; SCRIPT_HASH_SIZE_V3];
                }
                coin
            })
            .collect()
    };
    let heavy_from = dir.join("heavy_from.bin");
    let heavy_to = dir.join("heavy_to.bin");
    write_flat(&heavy_from, &heavy(&from));
    write_flat(&heavy_to, &heavy(&to));
    let heavy_grouped = dir.join("heavy_delta.bin");
    let heavy_report = build_grouped_delta_from_flat_sets(
        &heavy_from,
        &heavy_to,
        &heavy_grouped,
        &Default::default(),
    )
    .unwrap();
    let heavy_bytes = fs::read(&heavy_grouped).unwrap();
    let mut pos = 4;
    let mut lengths = Vec::new();
    for _ in 0..heavy_report.scripts_changed {
        let (_, body) = read_delta_group_body(&heavy_bytes, &mut pos, &heavy_grouped).unwrap();
        lengths.push(body.len());
    }
    let payload = 3;
    let whales = lengths.iter().filter(|&&n| n > 255 * payload).count() as u64;
    assert_eq!(whales, 1, "{lengths:?}");
    let tiny = dir.join("onion-tiny");
    let tiny_pack = build_delta_onion_pack(
        &heavy_grouped,
        &tiny,
        &OnionPackOptions {
            entry_size: ONION_MERKLE_PATH_BYTES + payload,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(tiny_pack.whale_spks_excluded, 1);
    assert_eq!(tiny_pack.groups_packed, heavy_report.scripts_changed - 1);
    let tiny_index = fs::read(tiny.join(ONION_INDEX_FILENAME)).unwrap();
    for (record, &length) in tiny_index
        .chunks_exact(ONION_INDEX_RECORD_SIZE_V3)
        .zip(&lengths)
    {
        let whale = record[32..] == [0, 0, 0, 0, 0, 0, ONION_WHALE_FLAG];
        assert_eq!(whale, length > 255 * payload);
        if !whale {
            assert_eq!(record[38] as usize, length.div_ceil(payload));
        }
    }
    // The same script needs more than 255 chunks of 40 bytes only if its
    // delta is longer than 10,200 bytes; here it is listed, not skipped.
    let heavy_chunks = build_delta_chunks(
        &heavy_grouped,
        dir.join("heavy_chunks.bin"),
        dir.join("heavy_index.bin"),
    )
    .unwrap();
    assert_eq!(heavy_chunks.skipped_too_large, 0);
    assert!(lengths.iter().all(|&n| n <= 255 * CHUNK_SIZE));

    // An unmarked grouped delta is refused.
    let unmarked_grouped = dir.join("unmarked-delta.bin");
    fs::copy(&grouped, &unmarked_grouped).unwrap();
    mismatch(
        build_delta_chunks(&unmarked_grouped, dir.join("a.bin"), dir.join("b.bin")).map(drop),
        "delta chunks of an unmarked grouped delta",
    );
    mismatch(
        build_delta_onion_pack(
            &unmarked_grouped,
            dir.join("onion-unmarked"),
            &Default::default(),
        )
        .map(drop),
        "Onion pack of an unmarked grouped delta",
    );
    assert!(!dir.join("a.bin").exists() && !dir.join("b.bin").exists());
    assert!(!dir.join("onion-unmarked").exists());
}

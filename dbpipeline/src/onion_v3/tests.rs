use super::*;

const REGTEST_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fixtures/txoutset_regtest_111.dat"
);
const REGTEST_MUHASH: &str = "5b93564046e31a3798231c767eb24e45dd818b77ae022cbe8861e2af9d4a8c09";
// DB V3 seeds of the regtest fixture anchor (height 111), as the reference
// stages derive them from the `seed/v2` domain.
const REGTEST_V3_INDEX_MASTER: u64 = 0x226a_4c96_c67f_3928;
const REGTEST_V3_INDEX_TAG: u64 = 0x0350_f7ae_32fc_9de5;
const REGTEST_V3_CHUNK_MASTER: u64 = 0x4f07_49fc_a757_7dc2;

fn fresh_temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dbpipeline-v3-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    dir
}

fn file_sha256(path: &Path) -> String {
    hex::encode(sha256(&std::fs::read(path).unwrap()))
}

fn leaves(n: usize) -> Vec<Hash256> {
    (0..n)
        .map(|i| entry_leaf_hash(i as u32, &[i as u8; 40]))
        .collect()
}

/// What a client does with a bin: fold the path over the leaf and compare
/// with the level-8 node of the public tree-top.
fn verify_path(leaf: Hash256, index: u32, path: &[u8], top: &[Hash256]) -> bool {
    if path.len() != ONION_MERKLE_PATH_BYTES {
        return false;
    }
    let mut hash = leaf;
    for (level, sibling) in path.chunks_exact(MERKLE_HASH_SIZE).enumerate() {
        let sibling: Hash256 = sibling.try_into().unwrap();
        hash = if (index >> level) & 1 == 0 {
            compute_parent_n(&[hash, sibling])
        } else {
            compute_parent_n(&[sibling, hash])
        };
    }
    top.get((index >> ONION_IN_BIN_MERKLE_LEVELS) as usize) == Some(&hash)
}

/// Root of the tree whose level-8 nodes are `top`.
fn root_of_top(top: &[Hash256]) -> Hash256 {
    let mut level = top.to_vec();
    while level.len() > 1 {
        level = parent_level(&level);
    }
    level[0]
}

#[test]
fn every_leaf_verifies_against_the_top_for_sizes_around_the_boundaries() {
    for n in [1usize, 2, 3, 255, 256, 257, 511, 513, 1000] {
        let all = leaves(n);
        let tree = Tree::build(all.clone()).unwrap();
        assert_eq!(
            tree.top().len(),
            n.div_ceil(1 << ONION_IN_BIN_MERKLE_LEVELS)
        );
        assert_eq!(root_of_top(tree.top()), tree.root());
        for (i, leaf) in all.iter().enumerate() {
            let mut path = [0u8; ONION_MERKLE_PATH_BYTES];
            tree.write_path(i, &mut path);
            assert!(
                verify_path(*leaf, i as u32, &path, tree.top()),
                "n={n} i={i}"
            );
        }
    }
    assert!(Tree::build(Vec::new()).is_none());
}

#[test]
fn a_wrong_leaf_index_path_or_top_does_not_verify() {
    let all = leaves(600);
    let tree = Tree::build(all.clone()).unwrap();
    let mut path = [0u8; ONION_MERKLE_PATH_BYTES];
    tree.write_path(300, &mut path);
    assert!(verify_path(all[300], 300, &path, tree.top()));

    assert!(!verify_path(all[301], 300, &path, tree.top()));
    assert!(!verify_path(all[300], 301, &path, tree.top()));
    assert!(!verify_path(all[300], 300 - 256, &path, tree.top()));
    assert!(!verify_path(all[300], 300 + 256, &path, tree.top()));
    for level in 0..ONION_IN_BIN_MERKLE_LEVELS {
        let mut bad = path;
        bad[level * MERKLE_HASH_SIZE] ^= 1;
        assert!(!verify_path(all[300], 300, &bad, tree.top()));
    }
    let mut top = tree.top().to_vec();
    top[1][0] ^= 1;
    assert!(!verify_path(all[300], 300, &path, &top));
}

#[test]
fn leaf_hashes_bind_their_position_and_domain() {
    let payload = [7u8; 64];
    assert_ne!(
        index_leaf_hash(1, 2, &payload),
        index_leaf_hash(2, 1, &payload)
    );
    assert_ne!(
        index_leaf_hash(0, 5, &payload),
        index_leaf_hash(0, 6, &payload)
    );
    assert_ne!(entry_leaf_hash(5, &payload), entry_leaf_hash(6, &payload));
    assert_ne!(
        index_leaf_hash(0, 5, &payload),
        entry_leaf_hash(5, &payload)
    );
}

/// The golden vectors of the reference (`pir_core::onion_merkle_v3`), which
/// it shares with the web verifier.
#[test]
fn golden_vectors_match_the_reference() {
    let payload: Vec<u8> = (0..7424u32).map(|i| (i * 31 + 7) as u8).collect();
    assert_eq!(
        hex::encode(index_leaf_hash(74, 7_174, &payload)),
        "37209ad65a7b2bc1ab26ff263d7036815a4f0ce36f4a0d9d05e2e393b5f5193b"
    );
    assert_eq!(
        hex::encode(entry_leaf_hash(421_199, &payload)),
        "2cf9a9c6b9bb4c3db4080cea04f78cb54fe7a5b52e874c7e2470954d34ee425f"
    );
    let tree = Tree::build(leaves(600)).unwrap();
    assert_eq!(
        hex::encode(tree.root()),
        "63cfb22d65aafb8d5de42d987be721851b1f562c65b4d03d26070f971eacff48"
    );
    let mut path = [0u8; ONION_MERKLE_PATH_BYTES];
    tree.write_path(599, &mut path);
    assert_eq!(
        hex::encode(sha256(&path)),
        "aa4484e9dc98dbe17938587e1bb9db254d5d3b8699c395e1c6777bd6470eb703"
    );
    assert_eq!(
        hex::encode(onion_super_root(
            &[tree.root(), tree.top()[0]],
            &tree.top()[1]
        )),
        "8b3ee59b197c5d69e8ad70daf25681fd8c08a214faedc9fdaec53e4627e8d226"
    );
}

struct V3Options {
    anchor: [u8; CHAIN_ANCHOR_BYTES],
    entry_size: usize,
}

impl V3Options {
    fn index(&self) -> IndexCuckooOptions {
        IndexCuckooOptions {
            master_seed: REGTEST_V3_INDEX_MASTER,
            tag_seed: REGTEST_V3_INDEX_TAG,
            snapshot_anchor: Some(self.anchor),
            delta_anchor: None,
        }
    }

    fn chunk(&self) -> ChunkCuckooOptions {
        ChunkCuckooOptions {
            master_seed: REGTEST_V3_CHUNK_MASTER,
            snapshot_anchor: Some(self.anchor),
            delta_anchor: None,
        }
    }

    fn onion_data(&self) -> OnionDataCuckooOptions {
        OnionDataCuckooOptions {
            master_seed: REGTEST_V3_CHUNK_MASTER,
            snapshot_anchor: Some(self.anchor),
            delta_anchor: None,
            entry_size: self.entry_size,
        }
    }

    fn onion_index(&self) -> OnionIndexCuckooOptions {
        OnionIndexCuckooOptions {
            master_seed: REGTEST_V3_INDEX_MASTER,
            tag_seed: REGTEST_V3_INDEX_TAG,
            snapshot_anchor: Some(self.anchor),
            delta_anchor: None,
            entry_size: self.entry_size,
        }
    }

    fn onion_pack(&self) -> OnionPackOptions {
        OnionPackOptions {
            entry_size: self.entry_size,
            ..Default::default()
        }
    }
}

/// Materialize the regtest fixture as DB V3 flat records, marked.
fn regtest_v3_flat(dir: &Path) -> (PathBuf, V3Options) {
    let flat = dir.join("utxo_set.bin");
    record_schema_marker(&flat, Schema::V3).unwrap();
    let report = utxosnapshot::materialize_flat_utxo_set_keyed_with_progress(
        REGTEST_FIXTURE,
        &flat,
        REGTEST_MUHASH,
        utxosnapshot::ScriptKey::Sha256,
        0,
        |_| {},
    )
    .unwrap();
    let mut anchor = [0u8; CHAIN_ANCHOR_BYTES];
    anchor[..32].copy_from_slice(&report.header.base_hash);
    anchor[32..].copy_from_slice(&111u32.to_le_bytes());
    std::fs::write(dir.join("chain_anchor.bin"), anchor).unwrap();
    (
        flat,
        V3Options {
            anchor,
            entry_size: DEFAULT_ONION_ENTRY_SIZE,
        },
    )
}

/// The DB V3 Onion packing, CHUNK cuckoo and INDEX stages on a marked flat
/// file: every path area is still zero.
fn build_v3_onion_tables(flat: &Path, dir: &Path, options: &V3Options) {
    build_onion_pack_with_schema(flat, dir, &options.onion_pack(), Schema::V3).unwrap();
    build_onion_data_cuckoo_with_schema(
        dir.join(ONION_PACKED_ENTRIES_FILENAME),
        dir,
        &options.onion_data(),
        Schema::V3,
    )
    .unwrap();
    build_onion_index_cuckoo_with_schema(
        dir.join(ONION_INDEX_FILENAME),
        dir,
        &options.onion_index(),
        Schema::V3,
    )
    .unwrap();
}

/// [`build_v3_onion_tables`], then the in-bin Merkle.
fn build_v3_onion(flat: &Path, dir: &Path, options: &V3Options) -> OnionMerkleV3BuildReport {
    build_v3_onion_tables(flat, dir, options);
    build_onion_merkle_v3(
        dir.join(ONION_INDEX_BINS_FILENAME),
        dir.join(ONION_PACKED_ENTRIES_FILENAME),
        dir,
        options.entry_size,
    )
    .unwrap()
}

/// Every DB V3 stage on the committed fixture. The hashes of the files a
/// deterministic reference stage writes are those of the reference build of
/// this fixture (`DB_SCHEMA=3 scripts/build_full.sh` of BitcoinPIR, stage
/// binaries at 1320b7e4). The reference chunk stage writes script groups in
/// a per-run random order; for the chunk, INDEX, cuckoo and bucket Merkle
/// files the hashes are those of this builder's sorted order, and the
/// reference cuckoo and Merkle stages reproduce them from these chunks.
#[test]
fn regtest_db_v3_pipeline_matches_the_reference_files() {
    let dir = fresh_temp_dir("regtest");
    let (flat, options) = regtest_v3_flat(&dir);

    let chunks = build_utxo_chunks_with_schema(&flat, &dir, &Default::default(), Schema::V3)
        .expect("chunks");
    assert_eq!(
        chunks,
        UtxoChunkBuildReport {
            input_entries: 115,
            dust_utxos_skipped: 0,
            whale_spks_excluded: 0,
            groups_written: 9,
            index_entries: 9,
            chunks_written: 111,
            chunks_file_bytes: 4_440,
            index_file_bytes: 9 * 37,
            data_bytes: 4_375,
            padding_bytes: 65,
        }
    );
    let index = build_index_cuckoo_with_schema(
        dir.join(UTXO_CHUNKS_INDEX_FILENAME),
        dir.join(INDEX_CUCKOO_FILENAME),
        &options.index(),
        Schema::V3,
    )
    .expect("index cuckoo");
    assert_eq!(index.bins_per_table, 1);
    assert_eq!(index.output_bytes, 3_976);
    let chunk = build_chunk_cuckoo_with_schema(
        dir.join(UTXO_CHUNKS_FILENAME),
        dir.join(CHUNK_CUCKOO_FILENAME),
        &options.chunk(),
        Schema::V3,
    )
    .expect("chunk cuckoo");
    assert_eq!(chunk.bins_per_table, 3);
    assert_eq!(chunk.output_bytes, 31_748);
    let bucket = build_bucket_merkle_with_schema(
        dir.join(INDEX_CUCKOO_FILENAME),
        dir.join(CHUNK_CUCKOO_FILENAME),
        &dir,
        &Default::default(),
        Schema::V3,
    )
    .expect("bucket merkle");
    assert_eq!(
        hex::encode(bucket.super_root),
        "a46932a4cbd749dcb8e97dd3d9f1bcea9eecbce4d253c8225d4a0b9b26f34dcd"
    );

    let pack = build_onion_pack_with_schema(&flat, &dir, &options.onion_pack(), Schema::V3)
        .expect("onion pack");
    assert_eq!(
        pack,
        OnionPackReport {
            input_entries: 115,
            dust_utxos_skipped: 0,
            whale_spks_excluded: 0,
            groups_packed: 9,
            onion_entries: 1,
            packed_file_bytes: 7_680,
            index_file_bytes: 9 * 39,
            data_bytes: 4_375,
            // Of the 7,424 payload bytes; the 256 path bytes are not padding.
            padding_bytes: 3_049,
            max_serialized_len: 3_801,
        }
    );
    let data = build_onion_data_cuckoo_with_schema(
        dir.join(ONION_PACKED_ENTRIES_FILENAME),
        &dir,
        &options.onion_data(),
        Schema::V3,
    )
    .expect("onion data cuckoo");
    assert_eq!(
        data,
        OnionDataCuckooBuildReport {
            packed_entries: 1,
            bins_per_table: 2,
            output_bytes: 712,
            bin_hashes_file_bytes: 0,
            total_placements: 3,
        }
    );
    let onion_index = build_onion_index_cuckoo_with_schema(
        dir.join(ONION_INDEX_FILENAME),
        &dir,
        &options.onion_index(),
        Schema::V3,
    )
    .expect("onion index cuckoo");
    assert_eq!(
        onion_index,
        OnionIndexCuckooBuildReport {
            index_entries: 9,
            non_whale_entries: 9,
            bins_per_table: 1,
            slots_per_bin: 494,
            raw_bins_file_bytes: 576_000,
            meta_file_bytes: 80,
            bin_hashes_file_bytes: 0,
            total_placements: 27,
        }
    );
    // Before the Merkle stage every path area is zero.
    let bins = std::fs::read(dir.join(ONION_INDEX_BINS_FILENAME)).unwrap();
    assert!(bins
        .chunks_exact(7_680)
        .all(|bin| bin[7_410..].iter().all(|&b| b == 0)));
    let merkle = build_onion_merkle_v3(
        dir.join(ONION_INDEX_BINS_FILENAME),
        dir.join(ONION_PACKED_ENTRIES_FILENAME),
        &dir,
        7_680,
    )
    .expect("onion merkle");
    assert_eq!(
        merkle,
        OnionMerkleV3BuildReport {
            index_k: 75,
            index_bins_per_table: 1,
            total_packed_entries: 1,
            in_bin_levels: 8,
            tree_count: 76,
            index_tree_top_nodes: 1,
            chunk_tree_top_nodes: 1,
            tree_tops_file_bytes: 3_348,
            roots_file_bytes: 2_432,
            super_root: hash_from_hex(
                "78546012e5be5a331abc1b173c9544a6d3ecccfd2883aef71dd093328cfd7e9b"
            ),
        }
    );

    for (file, expected) in [
        // Byte-identical to the reference build.
        (
            "utxo_set.bin",
            "b43c35ec049a5c82cee2f89af521d9be290ddec86ee6beb0893534763ac8e044",
        ),
        (
            "utxo_set.bin.schema",
            "1121cfccd5913f0a63fec40a6ffd44ea64f9dc135c66634ba001d10bcf4302a2",
        ),
        (
            "utxo_chunks_index_nodust.bin.schema",
            "1121cfccd5913f0a63fec40a6ffd44ea64f9dc135c66634ba001d10bcf4302a2",
        ),
        (
            TOP100_FILENAME,
            "fa30d9871b24990ca256d9241bc1c2a837582065a1cf00b69db447300c252e40",
        ),
        (
            WHALES_FILENAME,
            "d681dbaccb9d4dce4579c9332901f96852bdef5014bce9e1185779d18b541c3b",
        ),
        (
            ONION_PACKED_ENTRIES_FILENAME,
            "33cf38ab95fcfc4ace2d888ff0009bda9b5379131803202952b2bda4e0c8b5c7",
        ),
        (
            ONION_INDEX_FILENAME,
            "ad77d43d031f6efc42da0b9dbc8bf5c184f5a0a672473ea3f6060381c5b03417",
        ),
        (
            "onion_index.bin.schema",
            "1121cfccd5913f0a63fec40a6ffd44ea64f9dc135c66634ba001d10bcf4302a2",
        ),
        (
            ONION_CHUNK_CUCKOO_FILENAME,
            "056052f46361ed92615ee26afa05ba6cbf5c7ebe66aeaac5da0b126edc545791",
        ),
        (
            ONION_INDEX_BINS_FILENAME,
            "2132ed922e9131511bf5ee6ff1f26cdc2ba0ed82c7ed8ab17d256126ee6985e3",
        ),
        (
            ONION_INDEX_META_FILENAME,
            "113ef4a6505e67716c8a8957345b65e513ecf54961a38ff082d729b2d43c0ba4",
        ),
        (
            ONION_MERKLE_ROOT_FILENAME,
            "4bb345a307c49344f09eff7dd1c1ec7dd2b0486a4a07df2ba14624d601a7fa7a",
        ),
        (
            ONION_MERKLE_ROOTS_FILENAME,
            "006d74a4bdd08ff0711287c9c77514fc01829d31b0810f07445c946d8a362967",
        ),
        (
            ONION_MERKLE_TREE_TOPS_FILENAME,
            "6263aa3b8a7d6dd4c548a26d71445f9d3e668f6c6f90ed13f846d882db67231d",
        ),
        // This builder's deterministic group order; reproduced from these
        // chunks by the reference cuckoo and bucket Merkle stages.
        (
            UTXO_CHUNKS_FILENAME,
            "3ecc4639fd88d3ef91653d6c1e3fb24c845328413fcf326b05c9a8ad0f9106c7",
        ),
        (
            UTXO_CHUNKS_INDEX_FILENAME,
            "ff70fd8d1b18a684a3e1ff43ffed755a567aa910dda9d769851bb3054c34466f",
        ),
        (
            INDEX_CUCKOO_FILENAME,
            "b82fe417c5f96bb1e1f704982814ae0cf7212c9c03972f8a0cdc04ff8b823497",
        ),
        (
            CHUNK_CUCKOO_FILENAME,
            "f3321513aef795b8e0410075949e3d38d2077b88db0cb1292995004787bc6e7b",
        ),
        (
            MERKLE_BUCKET_ROOTS_FILENAME,
            "a46932a4cbd749dcb8e97dd3d9f1bcea9eecbce4d253c8225d4a0b9b26f34dcd",
        ),
        (
            MERKLE_BUCKET_TREE_TOPS_FILENAME,
            "c35b9eecace6ebb8925552f8c539cb6b8f813b91587df027dc6545edcc7e3f13",
        ),
    ] {
        assert_eq!(file_sha256(&dir.join(file)), expected, "{file}");
    }
    // DB V3 has no bin-hash and no sibling-row files.
    for absent in [
        ONION_INDEX_BIN_HASHES_FILENAME,
        ONION_DATA_BIN_HASHES_FILENAME,
        ONION_MERKLE_SIB_ROWS_INDEX_FILENAME,
        ONION_MERKLE_SIB_ROWS_DATA_FILENAME,
    ] {
        assert!(!dir.join(absent).exists(), "{absent}");
    }

    // Header magics: the DB V2 layouts under the V3 snapshot marker.
    for (file, legacy) in [
        (INDEX_CUCKOO_FILENAME, INDEX_CUCKOO_MAGIC),
        (CHUNK_CUCKOO_FILENAME, CHUNK_CUCKOO_MAGIC),
        (ONION_CHUNK_CUCKOO_FILENAME, ONION_DATA_CUCKOO_MAGIC),
        (ONION_INDEX_META_FILENAME, ONION_INDEX_META_MAGIC),
    ] {
        let bytes = std::fs::read(dir.join(file)).unwrap();
        assert_eq!(
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            legacy ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR,
            "{file}"
        );
    }

    let layout = inspect_full_build_onion_layout_v3(&dir).expect("scanner");
    assert_eq!(
        layout,
        ExistingOnionLayoutV2 {
            total_packed_entries: 1,
            entry_size: 7_680,
            index_bins_per_table: 1,
            chunk_bins_per_table: 2,
            index_master_seed: REGTEST_V3_INDEX_MASTER,
            index_tag_seed: REGTEST_V3_INDEX_TAG,
            chunk_master_seed: REGTEST_V3_CHUNK_MASTER,
            anchor_bytes: options.anchor.to_vec(),
            onion_super_root: merkle.super_root,
        }
    );
    // The DB V2 scanner does not accept a DB V3 directory.
    assert!(inspect_full_build_onion_layout_v2(&dir).is_err());

    // The DPF tables say the same: schema, bins, seeds and anchor.
    let index_table = dir.join(INDEX_CUCKOO_FILENAME);
    let chunk_table = dir.join(CHUNK_CUCKOO_FILENAME);
    assert_eq!(
        inspect_dpf_tables(&index_table, &chunk_table, Schema::V3).unwrap(),
        DpfTablesLayout {
            index_bins_per_table: 1,
            chunk_bins_per_table: 3,
            index_master_seed: REGTEST_V3_INDEX_MASTER,
            index_tag_seed: REGTEST_V3_INDEX_TAG,
            chunk_master_seed: REGTEST_V3_CHUNK_MASTER,
            anchor_bytes: options.anchor.to_vec(),
        }
    );
    assert!(matches!(
        inspect_dpf_tables(&index_table, &chunk_table, Schema::V2),
        Err(PipelineError::SchemaMismatch { .. })
    ));
    let original = std::fs::read(&chunk_table).unwrap();
    let mut other_anchor = original.clone();
    other_anchor[CHUNK_CUCKOO_HEADER_SIZE] ^= 1;
    std::fs::write(&chunk_table, &other_anchor).unwrap();
    assert!(matches!(
        inspect_dpf_tables(&index_table, &chunk_table, Schema::V3),
        Err(PipelineError::InvalidCuckooHeader { .. })
    ));
    std::fs::write(&chunk_table, &original[..original.len() - 1]).unwrap();
    assert!(matches!(
        inspect_dpf_tables(&index_table, &chunk_table, Schema::V3),
        Err(PipelineError::InvalidCuckooBody { .. })
    ));
    std::fs::write(&chunk_table, original).unwrap();

    // The outputs of a stage are never overwritten.
    assert!(matches!(
        build_onion_merkle_v3(
            dir.join(ONION_INDEX_BINS_FILENAME),
            dir.join(ONION_PACKED_ENTRIES_FILENAME),
            &dir,
            7_680,
        ),
        Err(PipelineError::OutputExists(_))
    ));
    // Every tree of this fixture is a single leaf, whose path is its eight
    // zero-hash siblings: the path areas are still zero.
    let bins = std::fs::read(dir.join(ONION_INDEX_BINS_FILENAME)).unwrap();
    assert!(bins
        .chunks_exact(7_680)
        .all(|bin| bin[7_410..].iter().all(|&b| b == 0)));

    let _ = std::fs::remove_dir_all(dir);
}

/// Deterministic DB V3 flat records: `scripts` single-UTXO scripts.
fn synthetic_v3_flat(path: &Path, scripts: u32) {
    let mut bytes = Vec::with_capacity(scripts as usize * FLAT_UTXO_ENTRY_SIZE_V3);
    for i in 0..scripts {
        bytes.extend_from_slice(&sha256(&[b"script".as_slice(), &i.to_le_bytes()].concat()));
        bytes.extend_from_slice(&sha256(&[b"txid".as_slice(), &i.to_le_bytes()].concat()));
        bytes.extend_from_slice(&(i % 7).to_le_bytes());
        bytes.extend_from_slice(&(1_000 + i as u64).to_le_bytes());
        bytes.extend_from_slice(&(i % 1_000).to_le_bytes());
    }
    record_schema_marker(path, Schema::V3).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A database whose trees have more than 256 leaves: several tree-top nodes
/// per tree, odd levels padded with the zero hash, entries spanning bins.
/// Every stored path must fold to the tree-top the stage published, and the
/// tree-tops to the roots and the super-root.
#[test]
fn multi_level_trees_verify_from_the_published_tree_tops() {
    let dir = fresh_temp_dir("multi-level");
    let flat = dir.join("utxo_set.bin");
    synthetic_v3_flat(&flat, 13_000);
    // 30 payload bytes: two 15-byte slots per INDEX bin, and every script's
    // 43 serialized bytes span two packed entries.
    let entry_size = ONION_MERKLE_PATH_BYTES + 30;
    let options = V3Options {
        anchor: [0x5a; CHAIN_ANCHOR_BYTES],
        entry_size,
    };
    let report = build_v3_onion(&flat, &dir, &options);
    assert_eq!(report.total_packed_entries, 26_000);
    assert!(report.index_bins_per_table > 256);
    assert_eq!(
        report.index_tree_top_nodes,
        report.index_bins_per_table.div_ceil(256)
    );
    assert_eq!(report.chunk_tree_top_nodes, 26_000u32.div_ceil(256));

    let layout = inspect_full_build_onion_layout_v3(&dir).expect("scanner");
    assert_eq!(layout.entry_size as usize, entry_size);
    assert_eq!(layout.total_packed_entries, 26_000);
    assert_eq!(layout.index_bins_per_table, report.index_bins_per_table);
    assert_eq!(layout.onion_super_root, report.super_root);

    // Parse the tree-tops as a client does.
    let tops_bytes = std::fs::read(dir.join(ONION_MERKLE_TREE_TOPS_FILENAME)).unwrap();
    assert_eq!(u32::from_le_bytes(tops_bytes[0..4].try_into().unwrap()), 76);
    let mut pos = 4;
    let mut tops: Vec<Vec<Hash256>> = Vec::new();
    for _ in 0..76 {
        assert_eq!(tops_bytes[pos], 8, "cache_from_level");
        let total = u32::from_le_bytes(tops_bytes[pos + 1..pos + 5].try_into().unwrap());
        assert_eq!(
            u16::from_le_bytes(tops_bytes[pos + 5..pos + 7].try_into().unwrap()),
            2,
            "arity"
        );
        assert_eq!(tops_bytes[pos + 7], 1, "cached levels");
        let count = u32::from_le_bytes(tops_bytes[pos + 8..pos + 12].try_into().unwrap());
        assert_eq!(count, total);
        pos += 12;
        tops.push(
            tops_bytes[pos..pos + count as usize * 32]
                .chunks_exact(32)
                .map(|h| h.try_into().unwrap())
                .collect(),
        );
        pos += count as usize * 32;
    }
    assert_eq!(pos, tops_bytes.len());

    let roots = std::fs::read(dir.join(ONION_MERKLE_ROOTS_FILENAME)).unwrap();
    assert_eq!(roots.len(), 76 * 32);
    for (top, root) in tops.iter().zip(roots.chunks_exact(32)) {
        assert_eq!(root_of_top(top), root);
    }
    let mut preimage = SUPER_ROOT_DOMAIN.to_vec();
    preimage.extend_from_slice(&roots);
    assert_eq!(sha256(&preimage), report.super_root);
    assert_eq!(
        std::fs::read(dir.join(ONION_MERKLE_ROOT_FILENAME)).unwrap(),
        report.super_root
    );

    let payload = entry_size - ONION_MERKLE_PATH_BYTES;
    let bins = std::fs::read(dir.join(ONION_INDEX_BINS_FILENAME)).unwrap();
    let per_group = report.index_bins_per_table as usize;
    for (i, bin) in bins.chunks_exact(entry_size).enumerate() {
        let (group, index) = (i / per_group, i % per_group);
        let leaf = index_leaf_hash(group as u16, index as u32, &bin[..payload]);
        assert!(
            verify_path(leaf, index as u32, &bin[payload..], &tops[group]),
            "index group {group} bin {index}"
        );
    }
    let packed = std::fs::read(dir.join(ONION_PACKED_ENTRIES_FILENAME)).unwrap();
    for (entry_id, entry) in packed.chunks_exact(entry_size).enumerate() {
        let leaf = entry_leaf_hash(entry_id as u32, &entry[..payload]);
        assert!(
            verify_path(leaf, entry_id as u32, &entry[payload..], &tops[75]),
            "entry {entry_id}"
        );
    }

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn scanner_rejects_any_change_to_a_db_v3_directory() {
    let dir = fresh_temp_dir("scanner");
    let flat = dir.join("utxo_set.bin");
    synthetic_v3_flat(&flat, 600);
    // 37 payload bytes: two 15-byte slots and 7 bytes of padding per INDEX
    // bin, a dozen bins per group, and one packed entry per script (36
    // serialized bytes), so every tree has several leaves and the paths are
    // not all zero.
    let entry_size = ONION_MERKLE_PATH_BYTES + 37;
    let payload = 37;
    let options = V3Options {
        anchor: [0x5a; CHAIN_ANCHOR_BYTES],
        entry_size,
    };
    let report = build_v3_onion(&flat, &dir, &options);
    assert_eq!(report.total_packed_entries, 600);
    assert!(report.index_bins_per_table > 4);
    let layout = inspect_full_build_onion_layout_v3(&dir).expect("clean directory");
    assert_eq!(layout.entry_size as usize, entry_size);

    let flip = |name: &str, offset: usize| {
        let path = dir.join(name);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[offset] ^= 1;
        std::fs::write(&path, bytes).unwrap();
    };
    let rejected = |what: &str| {
        let err = inspect_full_build_onion_layout_v3(&dir)
            .expect_err(what)
            .to_string();
        assert!(
            err.contains(what),
            "expected an error about `{what}`, got: {err}"
        );
    };
    // One flipped byte, restored after each check.
    for (name, offset, what) in [
        // A slot byte, a pad byte and a path byte of INDEX bin 3 of group 0.
        (
            ONION_INDEX_BINS_FILENAME,
            3 * entry_size,
            "index in-bin Merkle path",
        ),
        (
            ONION_INDEX_BINS_FILENAME,
            3 * entry_size + 33,
            "index bin padding",
        ),
        (
            ONION_INDEX_BINS_FILENAME,
            3 * entry_size + payload + 33,
            "index in-bin Merkle path",
        ),
        // A payload byte and a path byte of packed entry 400.
        (
            ONION_PACKED_ENTRIES_FILENAME,
            400 * entry_size + 5,
            "packed entry in-bin Merkle path",
        ),
        (
            ONION_PACKED_ENTRIES_FILENAME,
            400 * entry_size + entry_size - 1,
            "packed entry in-bin Merkle path",
        ),
        (ONION_MERKLE_TREE_TOPS_FILENAME, 20, "tree-tops"),
        (ONION_MERKLE_ROOTS_FILENAME, 75 * 32, "roots recomputed"),
        (ONION_MERKLE_ROOT_FILENAME, 0, "ordered Onion roots"),
        // Table geometry and the anchor are bound by the two headers.
        (ONION_INDEX_META_FILENAME, 16, "index slots per bin"),
        (
            ONION_INDEX_META_FILENAME,
            20,
            "whole number of bins per group",
        ),
        (ONION_INDEX_META_FILENAME, 44, "anchors differ"),
        (ONION_CHUNK_CUCKOO_FILENAME, 28, "total_packed_entries"),
        (ONION_CHUNK_CUCKOO_FILENAME, 16, "wrong length"),
    ] {
        flip(name, offset);
        rejected(what);
        flip(name, offset);
    }
    inspect_full_build_onion_layout_v3(&dir).expect("restored directory");

    // A DB V2 header is the other schema, not a damaged DB V3 one.
    for (name, legacy) in [
        (ONION_INDEX_META_FILENAME, ONION_INDEX_META_MAGIC),
        (ONION_CHUNK_CUCKOO_FILENAME, ONION_DATA_CUCKOO_MAGIC),
    ] {
        let path = dir.join(name);
        let original = std::fs::read(&path).unwrap();
        let mut v2 = original.clone();
        v2[0..8].copy_from_slice(&(legacy ^ ANCHOR_MAGIC_SNAPSHOT_XOR).to_le_bytes());
        std::fs::write(&path, v2).unwrap();
        assert!(matches!(
            inspect_full_build_onion_layout_v3(&dir),
            Err(PipelineError::SchemaMismatch { .. })
        ));
        std::fs::write(&path, original).unwrap();
    }

    // The CHUNK cuckoo table: entry 0 moved to a bin of its group none of
    // the six hash functions maps it to.
    let cuckoo_path = dir.join(ONION_CHUNK_CUCKOO_FILENAME);
    let original = std::fs::read(&cuckoo_path).unwrap();
    let body = ONION_DATA_CUCKOO_HEADER_SIZE + CHAIN_ANCHOR_BYTES;
    let bins = layout.chunk_bins_per_table as usize;
    let at = |slot: usize| body + slot * 4..body + slot * 4 + 4;
    let slot = original[body..]
        .chunks_exact(4)
        .position(|id| id == [0u8; 4])
        .unwrap();
    let group = slot / bins;
    let allowed: Vec<usize> = (0..ONION_DATA_CUCKOO_HASHES)
        .map(|h| {
            cuckoo_hash_int(
                0,
                derive_cuckoo_key(REGTEST_V3_CHUNK_MASTER, group, h),
                bins,
            )
        })
        .collect();
    assert!(allowed.contains(&(slot % bins)));
    let elsewhere = (0..bins).find(|bin| !allowed.contains(bin)).unwrap();
    let mut moved = original.clone();
    moved[at(slot)].copy_from_slice(&EMPTY.to_le_bytes());
    moved[at(group * bins + elsewhere)].copy_from_slice(&0u32.to_le_bytes());
    std::fs::write(&cuckoo_path, &moved).unwrap();
    rejected("chunk entry id 0 occupies impossible bin");
    // A placement dropped, an entry placed twice in one group, and an entry
    // id beyond the packed entries.
    let mut dropped = original.clone();
    dropped[at(slot)].copy_from_slice(&EMPTY.to_le_bytes());
    std::fs::write(&cuckoo_path, &dropped).unwrap();
    rejected("chunk entry id 0 has incomplete deterministic placements");
    let empty = group * bins
        + original[at(group * bins).start..at((group + 1) * bins).start]
            .chunks_exact(4)
            .position(|id| id == EMPTY.to_le_bytes())
            .unwrap();
    let mut twice = original.clone();
    twice[at(empty)].copy_from_slice(&0u32.to_le_bytes());
    std::fs::write(&cuckoo_path, &twice).unwrap();
    rejected("chunk entry id 0 is duplicated in group");
    let mut beyond = original.clone();
    beyond[at(empty)].copy_from_slice(&600u32.to_le_bytes());
    std::fs::write(&cuckoo_path, &beyond).unwrap();
    rejected("chunk entry id 600 is outside total_packed_entries");
    std::fs::write(&cuckoo_path, original).unwrap();

    // Files of the other layouts do not belong in a DB V3 directory.
    for (name, what) in [
        (ONION_SHARED_NTT_FILENAME, "NTT-form"),
        (ONION_INDEX_ALL_FILENAME, "NTT-form"),
        (ONION_INDEX_BIN_HASHES_FILENAME, "DB V2"),
        (ONION_DATA_BIN_HASHES_FILENAME, "DB V2"),
        (ONION_MERKLE_SIB_ROWS_INDEX_FILENAME, "DB V2"),
        (ONION_MERKLE_SIB_ROWS_DATA_FILENAME, "DB V2"),
    ] {
        std::fs::write(dir.join(name), b"x").unwrap();
        rejected(what);
        std::fs::remove_file(dir.join(name)).unwrap();
    }
    for name in [ONION_PACKED_ENTRIES_FILENAME, ONION_INDEX_BINS_FILENAME] {
        let path = dir.join(name);
        let hidden = dir.join("hidden");
        std::fs::rename(&path, &hidden).unwrap();
        rejected("missing required raw Onion artifact");
        std::fs::rename(&hidden, &path).unwrap();
    }
    inspect_full_build_onion_layout_v3(&dir).expect("restored directory");

    // The Merkle stage does not run twice: these bins hold their paths, and
    // hashing them again would commit to other trees.
    let again = dir.join("again");
    let before = (
        file_sha256(&dir.join(ONION_INDEX_BINS_FILENAME)),
        file_sha256(&dir.join(ONION_PACKED_ENTRIES_FILENAME)),
    );
    let err = build_onion_merkle_v3(
        dir.join(ONION_INDEX_BINS_FILENAME),
        dir.join(ONION_PACKED_ENTRIES_FILENAME),
        &again,
        entry_size,
    )
    .unwrap_err();
    assert!(matches!(err, PipelineError::SchemaMismatch { .. }), "{err}");
    assert_eq!(std::fs::read_dir(&again).unwrap().count(), 0);
    assert_eq!(
        before,
        (
            file_sha256(&dir.join(ONION_INDEX_BINS_FILENAME)),
            file_sha256(&dir.join(ONION_PACKED_ENTRIES_FILENAME)),
        )
    );
    // Nor with another bin size than the tables were built for.
    let err = build_onion_merkle_v3(
        dir.join(ONION_INDEX_BINS_FILENAME),
        dir.join(ONION_PACKED_ENTRIES_FILENAME),
        &again,
        entry_size + 1,
    )
    .unwrap_err();
    assert!(
        matches!(err, PipelineError::InvalidExistingOnionLayout(_)),
        "{err}"
    );

    let _ = std::fs::remove_dir_all(dir);
}

/// A stage of one schema refuses inputs built for the other, in both
/// directions, and leaves nothing behind.
#[test]
fn stages_refuse_inputs_of_the_other_schema() {
    let dir = fresh_temp_dir("mixing");
    let v2 = dir.join("v2");
    let v3 = dir.join("v3");
    std::fs::create_dir_all(&v2).unwrap();
    std::fs::create_dir_all(&v3).unwrap();
    let (flat_v3, options) = regtest_v3_flat(&v3);
    let flat_v2 = v2.join("utxo_set.bin");
    utxosnapshot::materialize_flat_utxo_set(REGTEST_FIXTURE, &flat_v2, REGTEST_MUHASH).unwrap();
    let out = dir.join("out");
    let mismatch = |result: Result<(), PipelineError>, what: &str| {
        let err = result.expect_err(what);
        assert!(
            matches!(err, PipelineError::SchemaMismatch { .. }),
            "{what}: {err}"
        );
        assert!(
            !out.exists() || std::fs::read_dir(&out).unwrap().count() == 0,
            "{what}: output left behind"
        );
    };
    let chunk_options = UtxoChunkBuildOptions::default();

    // Flat records.
    mismatch(
        build_utxo_chunks(&flat_v3, &out, &chunk_options).map(drop),
        "V2 chunks of V3 flat records",
    );
    mismatch(
        build_utxo_chunks_with_schema(&flat_v2, &out, &chunk_options, Schema::V3).map(drop),
        "V3 chunks of V2 flat records",
    );
    mismatch(
        build_onion_pack(&flat_v3, &out, &Default::default()).map(drop),
        "V2 Onion pack of V3 flat records",
    );
    mismatch(
        build_onion_pack_with_schema(&flat_v2, &out, &Default::default(), Schema::V3).map(drop),
        "V3 Onion pack of V2 flat records",
    );

    // INDEX records and chunks.
    build_utxo_chunks(&flat_v2, &v2, &chunk_options).unwrap();
    build_utxo_chunks_with_schema(&flat_v3, &v3, &chunk_options, Schema::V3).unwrap();
    let table = out.join("table.bin");
    mismatch(
        build_index_cuckoo(
            v3.join(UTXO_CHUNKS_INDEX_FILENAME),
            &table,
            &Default::default(),
        )
        .map(drop),
        "V2 INDEX cuckoo of V3 records",
    );
    mismatch(
        build_index_cuckoo_with_schema(
            v2.join(UTXO_CHUNKS_INDEX_FILENAME),
            &table,
            &options.index(),
            Schema::V3,
        )
        .map(drop),
        "V3 INDEX cuckoo of V2 records",
    );
    mismatch(
        build_chunk_cuckoo(v3.join(UTXO_CHUNKS_FILENAME), &table, &Default::default()).map(drop),
        "V2 CHUNK cuckoo of V3 chunks",
    );
    mismatch(
        build_chunk_cuckoo_with_schema(
            v2.join(UTXO_CHUNKS_FILENAME),
            &table,
            &options.chunk(),
            Schema::V3,
        )
        .map(drop),
        "V3 CHUNK cuckoo of V2 chunks",
    );

    // A DB V3 table needs its anchor: the legacy seeds are DB V2 only.
    assert!(matches!(
        build_index_cuckoo_with_schema(
            v3.join(UTXO_CHUNKS_INDEX_FILENAME),
            &table,
            &Default::default(),
            Schema::V3,
        ),
        Err(PipelineError::SchemaRequiresAnchor)
    ));
    assert!(matches!(
        build_chunk_cuckoo_with_schema(
            v3.join(UTXO_CHUNKS_FILENAME),
            &table,
            &Default::default(),
            Schema::V3,
        ),
        Err(PipelineError::SchemaRequiresAnchor)
    ));
    assert!(!table.exists());
    assert!(!out.exists() || std::fs::read_dir(&out).unwrap().count() == 0);

    // Cuckoo tables: the header magic tells them apart.
    let v2_anchored = IndexCuckooOptions {
        snapshot_anchor: Some(options.anchor),
        ..Default::default()
    };
    build_index_cuckoo(
        v2.join(UTXO_CHUNKS_INDEX_FILENAME),
        v2.join(INDEX_CUCKOO_FILENAME),
        &v2_anchored,
    )
    .unwrap();
    build_chunk_cuckoo(
        v2.join(UTXO_CHUNKS_FILENAME),
        v2.join(CHUNK_CUCKOO_FILENAME),
        &Default::default(),
    )
    .unwrap();
    build_index_cuckoo_with_schema(
        v3.join(UTXO_CHUNKS_INDEX_FILENAME),
        v3.join(INDEX_CUCKOO_FILENAME),
        &options.index(),
        Schema::V3,
    )
    .unwrap();
    build_chunk_cuckoo_with_schema(
        v3.join(UTXO_CHUNKS_FILENAME),
        v3.join(CHUNK_CUCKOO_FILENAME),
        &options.chunk(),
        Schema::V3,
    )
    .unwrap();
    for (index_dir, chunk_dir, schema, what) in [
        (&v3, &v3, Schema::V2, "V2 bucket Merkle of V3 tables"),
        (&v2, &v2, Schema::V3, "V3 bucket Merkle of V2 tables"),
        (&v3, &v2, Schema::V3, "V3 bucket Merkle of a V2 CHUNK table"),
        (&v2, &v3, Schema::V2, "V2 bucket Merkle of a V3 CHUNK table"),
    ] {
        mismatch(
            build_bucket_merkle_with_schema(
                index_dir.join(INDEX_CUCKOO_FILENAME),
                chunk_dir.join(CHUNK_CUCKOO_FILENAME),
                &out,
                &Default::default(),
                schema,
            )
            .map(drop),
            what,
        );
    }

    // Onion: packed entries go by the marker of the INDEX records beside
    // them, the INDEX records by their own.
    build_onion_pack(&flat_v2, &v2, &Default::default()).unwrap();
    build_onion_pack_with_schema(&flat_v3, &v3, &options.onion_pack(), Schema::V3).unwrap();
    mismatch(
        build_onion_data_cuckoo(
            v3.join(ONION_PACKED_ENTRIES_FILENAME),
            &out,
            &Default::default(),
        )
        .map(drop),
        "V2 Onion data cuckoo of V3 entries",
    );
    mismatch(
        build_onion_data_cuckoo_with_schema(
            v2.join(ONION_PACKED_ENTRIES_FILENAME),
            &out,
            &options.onion_data(),
            Schema::V3,
        )
        .map(drop),
        "V3 Onion data cuckoo of V2 entries",
    );
    mismatch(
        build_onion_index_cuckoo(v3.join(ONION_INDEX_FILENAME), &out, &Default::default())
            .map(drop),
        "V2 Onion INDEX cuckoo of V3 records",
    );
    mismatch(
        build_onion_index_cuckoo_with_schema(
            v2.join(ONION_INDEX_FILENAME),
            &out,
            &options.onion_index(),
            Schema::V3,
        )
        .map(drop),
        "V3 Onion INDEX cuckoo of V2 records",
    );
    for result in [
        build_onion_data_cuckoo_with_schema(
            v3.join(ONION_PACKED_ENTRIES_FILENAME),
            &out,
            &OnionDataCuckooOptions::default(),
            Schema::V3,
        )
        .map(drop),
        build_onion_index_cuckoo_with_schema(
            v3.join(ONION_INDEX_FILENAME),
            &out,
            &OnionIndexCuckooOptions::default(),
            Schema::V3,
        )
        .map(drop),
    ] {
        assert!(matches!(result, Err(PipelineError::SchemaRequiresAnchor)));
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    }

    // In-bin Merkle over a DB V2 Onion directory: refused by its headers,
    // with both tables untouched.
    let v2_onion_data = OnionDataCuckooOptions {
        snapshot_anchor: Some(options.anchor),
        ..Default::default()
    };
    let v2_onion_index = OnionIndexCuckooOptions {
        snapshot_anchor: Some(options.anchor),
        ..Default::default()
    };
    build_onion_data_cuckoo(v2.join(ONION_PACKED_ENTRIES_FILENAME), &v2, &v2_onion_data).unwrap();
    build_onion_index_cuckoo(v2.join(ONION_INDEX_FILENAME), &v2, &v2_onion_index).unwrap();
    let before = (
        file_sha256(&v2.join(ONION_INDEX_BINS_FILENAME)),
        file_sha256(&v2.join(ONION_PACKED_ENTRIES_FILENAME)),
    );
    mismatch(
        build_onion_merkle_v3(
            v2.join(ONION_INDEX_BINS_FILENAME),
            v2.join(ONION_PACKED_ENTRIES_FILENAME),
            &out,
            DEFAULT_ONION_ENTRY_SIZE,
        )
        .map(drop),
        "in-bin Merkle of a V2 Onion directory",
    );
    assert_eq!(
        before,
        (
            file_sha256(&v2.join(ONION_INDEX_BINS_FILENAME)),
            file_sha256(&v2.join(ONION_PACKED_ENTRIES_FILENAME)),
        )
    );
    // DB V3 headers over tables with data where the path belongs (what DB V2
    // tables hold there) are refused before anything is written.
    for name in [ONION_PACKED_ENTRIES_FILENAME, ONION_INDEX_BINS_FILENAME] {
        let forged = dir.join(format!("forged-{name}"));
        std::fs::create_dir_all(&forged).unwrap();
        build_v3_onion_tables(&flat_v3, &forged, &options);
        let path = forged.join(name);
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() = 1;
        std::fs::write(&path, &bytes).unwrap();
        let before = (
            file_sha256(&forged.join(ONION_INDEX_BINS_FILENAME)),
            file_sha256(&forged.join(ONION_PACKED_ENTRIES_FILENAME)),
        );
        mismatch(
            build_onion_merkle_v3(
                forged.join(ONION_INDEX_BINS_FILENAME),
                forged.join(ONION_PACKED_ENTRIES_FILENAME),
                &out,
                DEFAULT_ONION_ENTRY_SIZE,
            )
            .map(drop),
            "in-bin Merkle over a used path area",
        );
        assert_eq!(
            before,
            (
                file_sha256(&forged.join(ONION_INDEX_BINS_FILENAME)),
                file_sha256(&forged.join(ONION_PACKED_ENTRIES_FILENAME)),
            )
        );
    }

    let _ = std::fs::remove_dir_all(dir);
}

/// A slot is identified by its tag alone, so a PBC group in which two script
/// keys share a tag is refused by both INDEX builders. A repeated key stands
/// in for a tag collision: both records get the same keyed tag in the same
/// three groups.
#[test]
fn db_v3_index_builders_refuse_a_shared_tag() {
    let dir = fresh_temp_dir("shared-tag");
    let anchor = [0x33; CHAIN_ANCHOR_BYTES];
    let key = |i: u32| sha256(&i.to_le_bytes());

    let index_path = dir.join(UTXO_CHUNKS_INDEX_FILENAME);
    let onion_index_path = dir.join(ONION_INDEX_FILENAME);
    for (path, record_size) in [(&index_path, 37), (&onion_index_path, 39)] {
        let mut records = Vec::new();
        for i in [0u32, 1, 2, 1, 3] {
            let mut record = vec![0u8; record_size];
            record[..32].copy_from_slice(&key(i));
            record[32] = i as u8;
            *record.last_mut().unwrap() = 1;
            records.extend_from_slice(&record);
        }
        record_schema_marker(path, Schema::V3).unwrap();
        std::fs::write(path, records).unwrap();
    }
    let shared_group = Schema::V3.derive_groups_3(&key(1), INDEX_K);
    let tag = u64::from_le_bytes(Schema::V3.tag(29, &key(1)));

    let output = dir.join(INDEX_CUCKOO_FILENAME);
    let err = build_index_cuckoo_with_schema(
        &index_path,
        &output,
        &IndexCuckooOptions {
            master_seed: 17,
            tag_seed: 29,
            snapshot_anchor: Some(anchor),
            delta_anchor: None,
        },
        Schema::V3,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            PipelineError::SharedIndexTag { table: "INDEX", group_id, tag: found }
                if shared_group.contains(&group_id) && found == tag
        ),
        "{err}"
    );
    assert!(!output.exists());

    let out = dir.join("onion");
    let err = build_onion_index_cuckoo_with_schema(
        &onion_index_path,
        &out,
        &OnionIndexCuckooOptions {
            master_seed: 17,
            tag_seed: 29,
            snapshot_anchor: Some(anchor),
            delta_anchor: None,
            entry_size: DEFAULT_ONION_ENTRY_SIZE,
        },
        Schema::V3,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            PipelineError::SharedIndexTag { table: "OnionPIR INDEX", group_id, tag: found }
                if shared_group.contains(&group_id) && found == tag
        ),
        "{err}"
    );
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);

    let _ = std::fs::remove_dir_all(dir);
}

/// The spooled DB V3 INDEX builder against a direct, all-in-memory
/// construction from the same primitives, including a global retry.
#[test]
fn spooled_db_v3_index_table_matches_a_direct_construction() {
    let dir = fresh_temp_dir("index-reference");
    let anchor = [0x51; CHAIN_ANCHOR_BYTES];
    let options = IndexCuckooOptions {
        master_seed: 17,
        tag_seed: 29,
        snapshot_anchor: Some(anchor),
        delta_anchor: None,
    };
    for count in [0u64, 1, 111, 2048] {
        let mut records = Vec::new();
        for i in 0..count {
            records.extend_from_slice(&sha256(&i.to_le_bytes()));
            records.extend_from_slice(&(i as u32 * 3).to_le_bytes());
            records.push((i % 101) as u8);
        }
        let input = dir.join(UTXO_CHUNKS_INDEX_FILENAME);
        record_schema_marker(&input, Schema::V3).unwrap();
        std::fs::write(&input, &records).unwrap();
        let output = dir.join(INDEX_CUCKOO_FILENAME);
        let report = build_index_cuckoo_with_schema(&input, &output, &options, Schema::V3).unwrap();

        let mut groups: Vec<Vec<usize>> = vec![Vec::new(); INDEX_K];
        for i in 0..count as usize {
            for group in Schema::V3.derive_groups_3(&records[i * 37..i * 37 + 32], INDEX_K) {
                groups[group].push(i);
            }
        }
        let mut bins = compute_bins_per_table(
            groups.iter().map(Vec::len).max().unwrap_or(0),
            INDEX_SLOTS_PER_BIN,
        );
        let tables = 'retry: loop {
            let mut tables = Vec::new();
            for (group, entries) in groups.iter().enumerate() {
                match build_index_cuckoo_table_for(
                    Schema::V3,
                    &records,
                    entries,
                    group,
                    bins,
                    options.master_seed,
                ) {
                    Ok(table) => tables.push(table),
                    Err(_) => {
                        bins += 1;
                        continue 'retry;
                    }
                }
            }
            break tables;
        };
        let mut expected = Vec::new();
        expected
            .extend_from_slice(&(INDEX_CUCKOO_MAGIC ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR).to_le_bytes());
        for n in [INDEX_K, INDEX_SLOTS_PER_BIN, bins, INDEX_PBC_HASHES] {
            expected.extend_from_slice(&(n as u32).to_le_bytes());
        }
        expected.extend_from_slice(&options.master_seed.to_le_bytes());
        expected.extend_from_slice(&options.tag_seed.to_le_bytes());
        expected.extend_from_slice(&anchor);
        for (group, table) in tables.iter().enumerate() {
            for &local in table {
                if local == EMPTY {
                    expected.extend_from_slice(&[0u8; INDEX_SLOT_SIZE]);
                } else {
                    let record = &records[groups[group][local as usize] * 37..][..37];
                    expected.extend_from_slice(&Schema::V3.tag(options.tag_seed, &record[..32]));
                    expected.extend_from_slice(&record[32..]);
                }
            }
        }
        assert_eq!(std::fs::read(&output).unwrap(), expected, "count={count}");
        assert_eq!(report.bins_per_table as usize, bins);
        assert_eq!(report.index_entries, count);
        assert_eq!(report.output_bytes, expected.len() as u64);
        std::fs::remove_file(&output).unwrap();
        std::fs::remove_file(&input).unwrap();
        std::fs::remove_file(schema_marker_path(&input)).unwrap();
    }
    // A truncated record file is reported with the DB V3 record size.
    let input = dir.join(UTXO_CHUNKS_INDEX_FILENAME);
    record_schema_marker(&input, Schema::V3).unwrap();
    std::fs::write(&input, [0u8; 25]).unwrap();
    assert!(matches!(
        build_index_cuckoo_with_schema(
            &input,
            dir.join(INDEX_CUCKOO_FILENAME),
            &options,
            Schema::V3
        ),
        Err(PipelineError::InvalidRecordFileSize {
            bytes: 25,
            record_size: 37,
            ..
        })
    ));

    let _ = std::fs::remove_dir_all(dir);
}

fn hash_from_hex(s: &str) -> Hash256 {
    hex::decode(s).unwrap().try_into().unwrap()
}

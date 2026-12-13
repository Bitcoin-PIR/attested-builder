use super::*;

fn fixture(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dbpipeline-schema-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    dir
}

/// The known-answer vectors of the reference (`pir_core::hash`).
#[test]
fn db_v3_hashes_match_the_reference_vectors() {
    let sh: Vec<u8> = (0..32).collect();
    assert_eq!(hash_for_group_v3(&sh, 0), 0xd84481e5e52ef03d);
    assert_eq!(hash_for_group_v3(&sh, 1), 0x2521b9d86777ccd1);
    assert_eq!(hash_for_group_v3(&sh, 2), 0x3b4e964d1e395438);
    assert_eq!(derive_groups_3_v3(&sh, 75), [18, 41, 51]);
    let key = derive_cuckoo_key(0x71a2ef38b4c90d15, 3, 1);
    assert_eq!(key, 0xa6bd4e9214b7a32f);
    assert_eq!(cuckoo_hash_v3(&sh, key, 1009), 972);
    assert_eq!(
        compute_tag_v3(0x0123456789abcdef, &sh),
        [0x20, 0x29, 0x90, 0x33, 0x7b, 0xb3, 0xfd, 0xb7]
    );
}

#[test]
fn widths_hashes_and_tags() {
    assert_eq!(SCRIPT_HASH_SIZE_V3, 32);
    assert_eq!(FLAT_UTXO_ENTRY_SIZE_V3, 80);
    assert_eq!(INDEX_RECORD_SIZE_V3, 37);
    assert_eq!(ONION_INDEX_RECORD_SIZE_V3, 39);
    assert_eq!(GROUP_SORT_RECORD_SIZE_V3, 89);

    // The seed is inside the hash: another seed is another tag, and the last
    // 12 key bytes matter.
    let sh: Vec<u8> = (0..32).collect();
    assert_ne!(compute_tag_v3(1, &sh), compute_tag_v3(2, &sh));
    let mut other = sh.clone();
    other[31] ^= 1;
    assert_ne!(compute_tag_v3(1, &sh), compute_tag_v3(1, &other));
    assert_ne!(
        derive_groups_3_v3(&sh, 1 << 20),
        derive_groups_3_v3(&other, 1 << 20)
    );
}

#[test]
fn onion_payload_leaves_the_merkle_path() {
    assert_eq!(ONION_MERKLE_PATH_BYTES, 256);
    assert_eq!(onion_payload_size(7_680).unwrap(), 7_424);
    assert_eq!(onion_payload_size(257).unwrap(), 1);
    for too_small in [0, 255, 256] {
        assert!(matches!(
            onion_payload_size(too_small),
            Err(PipelineError::InvalidOnionEntrySize(n)) if n == too_small
        ));
    }
}

#[test]
fn header_magics_carry_the_anchor_kind() {
    let snapshot = HeaderAnchorBytes::Snapshot([7; CHAIN_ANCHOR_BYTES]);
    let delta = HeaderAnchorBytes::Delta([9; DELTA_ANCHOR_BYTES]);
    for base in [
        INDEX_CUCKOO_MAGIC,
        CHUNK_CUCKOO_MAGIC,
        ONION_DATA_CUCKOO_MAGIC,
        ONION_INDEX_META_MAGIC,
    ] {
        let v3_snapshot = magic(base, Some(&snapshot)).unwrap();
        let v3_delta = magic(base, Some(&delta)).unwrap();
        assert_eq!(v3_snapshot, base ^ 0x0000_0003_0000_0000);
        assert_eq!(v3_delta, base ^ 0x0000_0004_0000_0000);
        assert!(matches!(
            magic(base, None),
            Err(PipelineError::SchemaRequiresAnchor)
        ));

        assert_eq!(anchor_len(v3_snapshot, base), Some(CHAIN_ANCHOR_BYTES));
        assert_eq!(anchor_len(v3_delta, base), Some(DELTA_ANCHOR_BYTES));
        // The base magic, the anchored magics of other formats (XOR 1, 2)
        // and unknown ones are no DB V3 magic.
        for xor in [
            0,
            0x0000_0001_0000_0000,
            0x0000_0002_0000_0000,
            0x0000_0005_0000_0000,
        ] {
            assert_eq!(anchor_len(base ^ xor, base), None);
        }
    }
}

/// The cases of the reference's `tag_check` tests.
#[test]
fn tag_check_refuses_a_shared_or_zero_tag() {
    assert!(check_group_tags("INDEX", 3, &mut []).is_ok());
    assert!(check_group_tags("INDEX", 3, &mut [5]).is_ok());
    assert!(check_group_tags("INDEX", 3, &mut [9, 1, 5, u64::MAX]).is_ok());
    assert!(matches!(
        check_group_tags("INDEX", 3, &mut [9, 1, 5, 9, 2]),
        Err(PipelineError::SharedIndexTag {
            table: "INDEX",
            group_id: 3,
            tag: 9
        })
    ));
    assert!(matches!(
        check_group_tags("OnionPIR INDEX", 74, &mut [9, 0, 5]),
        Err(PipelineError::ZeroIndexTag {
            table: "OnionPIR INDEX",
            group_id: 74
        })
    ));
    // The zero tag is reported before a shared one, as in the reference.
    assert!(matches!(
        check_group_tags("INDEX", 0, &mut [4, 4, 0]),
        Err(PipelineError::ZeroIndexTag { .. })
    ));
    let message = PipelineError::SharedIndexTag {
        table: "INDEX",
        group_id: 3,
        tag: 0xab,
    }
    .to_string();
    assert!(message.contains("[INDEX] PBC group 3"));
    assert!(message.contains("00000000000000ab"));
    assert!(message.contains("build at another height"));
}

#[test]
fn markers_bind_a_headerless_file_to_db_v3() {
    let dir = fixture("markers");
    let artifact = dir.join("utxo_set.bin");
    std::fs::write(&artifact, [0u8; 80]).unwrap();
    assert_eq!(
        schema_marker_path(&artifact),
        dir.join("utxo_set.bin.schema")
    );

    // Unmarked: refused.
    let err = require_schema_marker(&artifact).unwrap_err();
    assert!(matches!(err, PipelineError::SchemaMismatch { .. }));
    assert!(err.to_string().contains("is not marked DB V3"));
    refuse_stale_schema_marker(&artifact).unwrap();

    record_schema_marker(&artifact).unwrap();
    assert_eq!(
        std::fs::read(schema_marker_path(&artifact)).unwrap(),
        b"3\n"
    );
    require_schema_marker(&artifact).unwrap();
    assert!(matches!(
        refuse_stale_schema_marker(&artifact),
        Err(PipelineError::OutputExists(path)) if path == schema_marker_path(&artifact)
    ));

    // A marker with other content is refused.
    std::fs::write(schema_marker_path(&artifact), b"2\n").unwrap();
    let err = require_schema_marker(&artifact).unwrap_err();
    assert!(err.to_string().contains("schema marker is not `3`"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn files_without_script_keys_take_the_marker_of_their_records() {
    let dir = fixture("siblings");
    for (file, records) in [
        (UTXO_CHUNKS_FILENAME, UTXO_CHUNKS_INDEX_FILENAME),
        (DELTA_CHUNKS_FILENAME, DELTA_INDEX_FILENAME),
        (ONION_PACKED_ENTRIES_FILENAME, ONION_INDEX_FILENAME),
    ] {
        let path = dir.join(file);
        assert_eq!(sibling_index_records(&path), Some(dir.join(records)));
        assert!(require_sibling_schema_marker(&path).is_err());
        record_schema_marker(dir.join(records)).unwrap();
        require_sibling_schema_marker(&path).unwrap();
    }
    // Any other name cannot tell its schema.
    let other = dir.join("chunk-input");
    assert_eq!(sibling_index_records(&other), None);
    let err = require_sibling_schema_marker(&other).unwrap_err();
    assert!(err.to_string().contains("has no INDEX records beside it"));
    std::fs::remove_dir_all(dir).unwrap();
}

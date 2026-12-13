use ed25519_dalek::SigningKey;
use rootbundle::{
    sign_root_bundle, BuildKind, BuildParamsV3, ChainAnchor, NamedRoot, RootBundlePayload,
    SignedRootBundle,
};

/// The `params_hash` field of the payload vector: an opaque 32-byte value to
/// the payload encoding.
const VECTOR_PARAMS_HASH: &str = "375e7a9fed689aea244526915a84a503d074158ec1f28fee50c537e4408e4f6c";

fn payload() -> RootBundlePayload {
    RootBundlePayload {
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        build_kind: BuildKind::Snapshot,
        from_anchor: ChainAnchor {
            block_hash: [0; 32],
            height: 0,
        },
        anchor: ChainAnchor {
            block_hash: [0xab; 32],
            height: 950_000,
        },
        utxo_muhash: [0xcd; 32],
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: hex::decode(VECTOR_PARAMS_HASH).unwrap().try_into().unwrap(),
        issued_at: 1_780_000_000,
        roots: vec![
            NamedRoot {
                label: "dpf/chunk/super_root".into(),
                root: [2; 32],
            },
            NamedRoot {
                label: "dpf/index/super_root".into(),
                root: [1; 32],
            },
            NamedRoot {
                label: "onion/super_root".into(),
                root: [3; 32],
            },
        ],
    }
}

#[test]
fn v1_payload_and_signed_bundle_are_byte_stable() {
    let payload = payload();
    let key0 = SigningKey::from_bytes(&[7; 32]);
    let key1 = SigningKey::from_bytes(&[9; 32]);
    let bundle = SignedRootBundle {
        signatures: vec![
            sign_root_bundle(&payload, &key0).unwrap(),
            sign_root_bundle(&payload, &key1).unwrap(),
        ],
        payload,
    };

    let expected_payload = include_str!("../testdata/v1_payload.hex").trim();
    let expected_bundle = include_str!("../testdata/v1_bundle.hex").trim();
    assert_eq!(
        hex::encode(bundle.payload.encode().unwrap()),
        expected_payload
    );
    assert_eq!(hex::encode(bundle.encode().unwrap()), expected_bundle);

    let decoded = SignedRootBundle::decode(&hex::decode(expected_bundle).unwrap()).unwrap();
    assert_eq!(decoded.encode().unwrap(), bundle.encode().unwrap());
    let trusted: Vec<[u8; 32]> = include_str!("../testdata/v1_trusted_keys.hex")
        .lines()
        .map(|line| hex::decode(line).unwrap().try_into().unwrap())
        .collect();
    assert_eq!(decoded.verify_quorum(&trusted, 2), Ok(2));
}

/// The DB V3 build-params preimage and hash. Shared with BitcoinPIR:
/// `vendor/rootbundle`, `pir-db-attest` and the web verifier assert the same
/// bytes. The DPF and Onion bin counts differ so the two pairs cannot be
/// swapped unnoticed.
#[test]
fn v3_build_params_are_byte_stable_and_bind_the_onion_bins() {
    let params = BuildParamsV3::current(565_684, 1_064_454, 3_328, 964_962, 10_452, 38_572);
    assert_eq!(
        hex::encode(params.encode()),
        "0300500020002000250028000100080027004b000300b4a10800040002000d0014040000c000c07cba2800\
         0150000300063e1000030002002c0015020000c000c07cba200000000d000027000f00cc0050000800\
         20000800020062b90e00d4280000ac960000"
    );
    assert_eq!(
        hex::encode(params.params_hash()),
        "487b37b74690ab4310b1fafc5331fadd45097f18ef35dbac5d4130890b34eab0"
    );
    assert_eq!(
        hex::encode(
            BuildParamsV3 {
                onion_entry_size: 7_680,
                ..params
            }
            .params_hash()
        ),
        "9d7955eaad3a85531529665e8101c4839ca3c93eb0627029211a94de8ea8b301"
    );

    let mut changed = [params; 6];
    changed[0].index_bins_per_table += 1;
    changed[1].chunk_bins_per_table += 1;
    changed[2].onion_entry_size += 32;
    changed[3].onion_total_packed_entries += 1;
    changed[4].onion_index_bins_per_table += 1;
    changed[5].onion_chunk_bins_per_table += 1;
    for other in changed {
        assert_ne!(other.params_hash(), params.params_hash());
    }
}

/// The Onion trailer of the V3 preimage: Onion INDEX record size (39), slot
/// size (15), slots per bin, CHUNK groups (80), bucket Merkle arity (8),
/// Merkle hash size (32), the Merkle sibling levels stored in each Onion bin
/// (8) and the Onion Merkle arity (2), then the three Onion dimensions:
/// 102 bytes.
#[test]
fn v3_build_params_onion_trailer_layout() {
    let v3 = BuildParamsV3::current(565_684, 1_064_454, 3_328, 964_962, 10_452, 38_572).encode();
    assert_eq!(v3.len(), 102);
    let u16_at = |at: usize| u16::from_le_bytes(v3[at..at + 2].try_into().unwrap());
    assert_eq!(u16_at(74), 39);
    assert_eq!(u16_at(76), 15);
    // 3,328-byte bins: (3,328 - 256) / 15 slots of 15 bytes.
    assert_eq!(u16_at(78), 204);
    assert_eq!(u16_at(80), 80);
    assert_eq!(u16_at(82), 8);
    assert_eq!(u16_at(84), 32);
    assert_eq!(u16_at(86), 8);
    assert_eq!(u16_at(88), 2);
    let u32_at = |at: usize| u32::from_le_bytes(v3[at..at + 4].try_into().unwrap());
    assert_eq!(u32_at(70), 3_328);
    assert_eq!(u32_at(90), 964_962);
    assert_eq!(u32_at(94), 10_452);
    assert_eq!(u32_at(98), 38_572);
}

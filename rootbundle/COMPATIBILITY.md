# Root bundle compatibility policy

`rootbundle` is a wire-format and trust-boundary crate. Changes to its
canonical payload, signing preimage, decoder, or quorum semantics require:

1. updating the checked-in vectors under `testdata/` with the
   `golden_vector` example;
2. explaining why existing production bundle bytes remain accepted, or
   introducing a new explicitly versioned format and signing domain;
3. passing both the rootbundle compatibility job and the complete workspace
   test job; and
4. cutting a protected `rootbundle-vMAJOR.MINOR.PATCH` tag before downstream
   consumers move their exact git revision.

The seeds used by the golden vector are public test constants. They are not
builder credentials. Downstream compatibility tests should verify the exact
payload and signed-bundle hex from this directory before removing any local
copy of the implementation.

## DB V3 build parameters

`BuildParamsV3` (`src/v3.rs`) is a new, separately versioned encoding with its
own hash domain, `BPIR_BUILD_PARAMS_V3\0`. It does not change a byte of the V1
or V2 encodings, so every existing bundle and BuildEvidence stays accepted.
The V3 seed domain (`SEED_TAG_PREFIX_V2`) is likewise separate from the V1
one.

The encoding is 102 bytes. After `merkle_hash_bytes` come
`in_bin_merkle_levels` (8: every OnionPIR bin ends in 256 bytes of binary
Merkle siblings; V2 has a zero pad there) and the Onion `merkle_arity` (2), and
`index_slots_per_bin` is `(onion_entry_size - 256) / 15`. The fingerprint tag
is 8 bytes (a keyed SHA-256 over the seed and the script key), so the INDEX
slots are 13 bytes and the Onion INDEX slots 15, as in V2. The builder has not
produced a V3 BuildEvidence, so the earlier forms of this encoding (100 bytes;
102 bytes with a 16-byte tag) bind nothing.

`rootbundle-v0.2.0` is the first tag with this encoding (`v0.1.0` has no
`BuildParamsV3`).

The V3 preimage and hash vectors in `tests/golden_vectors.rs` are shared with
the BitcoinPIR repository (`vendor/rootbundle`, `pir-db-attest` and the web
verifier assert the same bytes). The V3 seed vectors in `src/lib.rs` equal
`pir_core::seeds` there. Change them in both repositories together.

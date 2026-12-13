# Attested Builder — Execution Plan (frozen 2026-06-12)

**Not current.** This file is the original design note (k-of-n Ed25519
root bundles, Nitro/TDX, client strict mode). What the repo actually
produces, and what it deliberately does not, is in [README.md](README.md).

Do not treat Phase 2–4 below as a backlog that means a backend is
unattested. Production trust is BuildEvidence v3 (DB V3, the only
format the builder builds) + SEV-SNP report-data binding, consumed by
BitcoinPIR pin tables. The stage, schema and evidence descriptions below
are those of 2026-06.

Status when written: Phase 0 started 2026-06-12. Owner decision log at
the bottom.

## Goal

Close the trust gap tracked in `docs/CODE_REVIEW_2026-06.md` (C1) and
README ("Trust-model note", 2026-06): the Merkle roots clients verify
against are currently supplied by the serving server itself. Replace
that with **builder-signed root bundles**: independent builders (plain
hosts, an AWS Nitro enclave, the SEV box) each rebuild the PIR database
from a muhash-verified UTXO snapshot and sign the identical canonical
bundle; clients accept roots only with a k-of-n quorum of pinned
builder keys.

Two trust layers, deliberately separate:

1. **"M is the real chain state."** The `gettxoutsetinfo muhash` at the
   chain anchor is checked by each builder operator against their *own*
   Bitcoin Core node. With independent operators this is socially
   verified, the same model as Core's assumeutxo hashes.
2. **"Roots R were honestly derived from the set committed by M."**
   This is what a builder asserts by signing, and what the Nitro
   enclave makes verifiable for a *single* operator: the enclave
   recomputes muhash over the ingested snapshot, refuses to build on
   mismatch, and its signing key never leaves the enclave.

Clients only ever verify plain Ed25519 k-of-n signatures (~50 lines).
Nitro attestation documents are an **auditor-level** artifact published
once per enclave generation — they prove a given builder pubkey is
enclave-resident with pinned PCRs; browsers never parse them.

## What exists in this directory (Phase 0, in progress)

- `coremuhash/` — MuHash3072 bit-compatible with Bitcoin Core
  (`src/crypto/muhash.cpp`). Verified against Core's canonical
  cross-implementation vector (`10d312b1…`) and RFC 8439 ChaCha20.
  Includes `combine()` for sharded snapshot scans.
- `rootbundle/` — the canonical signed bundle: chain anchor (reusing the
  `chain_anchor.bin` block-hash+height shape, snapshot and delta forms),
  full-UTXO-set muhash, **filter params** (576-sat dust threshold,
  100-UTXO whale cap — bound so "correct roots for different filtering"
  cannot be substituted), `params_hash` (SHA256 of a canonical
  K/K_CHUNK/bin-count/format blob), and a sorted list of named Merkle
  roots. Domain-separated Ed25519 signing, strict canonical
  encode/decode, `verify_quorum(trusted, threshold)`.
- `utxosnapshot/` — Core v2 `dumptxoutset` parser and MuHash verifier.
  It decodes the compressed snapshot coin format, then hashes the Core
  v31 `TxOutSer` preimage (`COutPoint || uint32(code) || CTxOut`) used
  by `gettxoutsetinfo muhash`. The committed regtest fixture is an
  end-to-end golden test.
- `dbpipeline/` — deterministic build stages split out of the legacy
  `build/` binaries. Currently includes `build_utxo_chunks`: verified
  flat `utxo_set.bin` → `utxo_chunks_nodust.bin`,
  `utxo_chunks_index_nodust.bin`, top-100 metadata, and whale metadata.
  It also includes the INDEX cuckoo/PBC table builder
  (`utxo_chunks_index_nodust.bin` → `batch_pir_cuckoo.bin`) and CHUNK
  cuckoo/PBC table builder (`utxo_chunks_nodust.bin` →
  `chunk_pir_cuckoo.bin`). Unlike the legacy `HashMap::drain()` binary,
  chunk groups are sorted by `script_hash` within each partition before
  writing, so output bytes do not depend on Rust's per-process hash-map
  seed. The cuckoo stages accept explicit seeds; the CLI can either use
  legacy defaults or derive INDEX/CHUNK/tag seeds from `chain_anchor.bin`
  via the same `BitcoinPIR/seed/v1/` tagged-hash rule as the main repo.
  Cuckoo table sizing starts at the legacy load-factor result and
  deterministically increments `bins_per_table` if an unpredictable
  chain-derived seed causes an insertion failure. When the CLI is given
  `--anchor`, INDEX/CHUNK cuckoo files use snapshot v2 headers (legacy
  magic XOR `0x0000000100000000`, then a 36-byte `chain_anchor.bin`
  trailer after the legacy header). The DPF/Harmony bucket-Merkle stage
  is also split out: `batch_pir_cuckoo.bin` + `chunk_pir_cuckoo.bin` →
  `merkle_bucket_{tree_tops,roots,root}.bin` plus any low-level
  sibling tables needed when a tree exceeds the 1024-node tree-top
  threshold. The Onion packed-entry stage is now split out too:
  verified flat `utxo_set.bin` → `onion_packed_entries.bin` +
  `onion_index.bin`, with the Onion entry size explicit in the stage
  options so root bundles can bind it. The pure Rust half of
  `gen_2_onion` is also split: `onion_packed_entries.bin` →
  `onion_chunk_cuckoo.bin` + `onion_data_bin_hashes.bin`, with
  chain-derived data-cuckoo seeds when `chain_anchor.bin` is supplied.
  The pure Rust half of `gen_3_onion` is split as well:
  `onion_index.bin` → `onion_index_bins.bin`, `onion_index_meta.bin`,
  and `onion_index_bin_hashes.bin`. The raw index-bin artifact keeps
  cuckoo/slot serialization out of the later OnionPIR preprocessing
  stage. The pure root/top half of `gen_4_build_merkle_onion` is split:
  `onion_index_bin_hashes.bin` + `onion_data_bin_hashes.bin` →
  `merkle_onion_{tree_tops,roots,root}.bin` plus raw sibling-row inputs
  `merkle_onion_sib_rows_{index,data}.bin`.
- `onionffi/` — optional-FFI wrappers for the C++ OnionPIR
  preprocessing stages. The default build stays link-light and rejects
  non-empty preprocessing; rebuilding with `--features ffi` enables
  data NTT preprocessing (`onion_shared_ntt.bin`), consolidated Onion
  index preprocessing (`onion_index_all.bin`), sibling-row
  preprocessing (`merkle_onion_sib_{index,data}.bin`), and the
  directory-level `preprocess-all` orchestration command.
- `builder/` — `pir-attested-builder` CLI wrappers for the split stages.
  It also emits unsigned canonical root-bundle payloads via
  `build-root-bundle-payload`: given an output directory, network magic,
  `chain_anchor.bin`, Core display muhash, layout bin counts, Onion entry
  size, and `issued_at`, it records the DPF/Harmony and Onion super
  roots plus SHA256 commitments for all known pipeline output files.
  `generate-builder-key` + `sign-root-bundle` provide the plain-host
  Ed25519 signing path over that exact payload, and
  `verify-root-bundle` exposes the same k-of-n pinned-key quorum check
  clients will eventually run in strict mode. `write-build-receipt`
  emits a line-oriented audit receipt tying together the signed bundle
  hash, source snapshot sha256/bytes, Core version string, anchor,
  muhash, signers, and all payload roots; the receipt is intentionally
  not a trust artifact, just the human/auditor index around the signed
  bundle and later TEE quote. The signer module keeps this as a narrow
  provider boundary so an SEV/TDX/Nitro resident key can later replace
  the local key file without changing the bundle format.
- `write-build-evidence` emits the byte-stable builder-attestation
  payload for a completed output directory. It records the source
  snapshot hash/size, Core version, builder commit/binary hash, optional
  TEE platform measurement, anchor/MuHash/layout, root-bundle payload
  hash, reproducibility manifest hashes, and `server-db/MANIFEST.toml`
  hash. `write-tee-report-data` derives the 64-byte value that a TEE
  quote must bind; `verify-build-evidence` re-checks the evidence against
  local files/expected anchor values and can compare that value against a
  raw SEV-SNP report's `REPORT_DATA`. `emit-sev-snp-quote` is the first
  concrete quote provider: inside an SEV-SNP guest with `/dev/sev-guest`,
  it asks the kernel for a report over that exact report-data value.
- `scripts/build-snapshot-database.sh` — the host/TEE orchestration
  entrypoint for a real snapshot: one MuHash-verifying materialization
  pass, deterministic DPF/Harmony and Onion database stages, optional
  OnionPIR FFI preprocessing, root-bundle payload/signature/receipt, and
  sorted sha256 manifests for comparing a TEE build against a host or
  another builder. By default it also stages the server-loadable subset
  under `server-db/` with a deterministic `MANIFEST.toml`; that directory
  is the one a BitcoinPIR server should point at so startup verification
  contributes a non-zero `manifest_roots` attestation commitment. The
  `stage-server-db <out-dir> [server-db-dir]` subcommand can add the same
  staging directory to an existing build output without re-running the
  snapshot pipeline. Setting `ROOTS_ONLY=1` switches the script into the
  TEE proof mode used by the temporary builder UKI: it still computes the
  database commitments through the existing deterministic stages, but
  skips Merkle sibling/tree-top artifact writes and deletes large
  serving/intermediate files as soon as the Merkle roots no longer need
  them. It writes a small roots-only `server-db/MANIFEST.toml` for
  evidence hashing. That manifest is not server-loadable. Full and
  roots-only builds both write `build-evidence.bin` and
  `build-evidence.report-data` by default; setting `EMIT_SEV_SNP_QUOTE=1`
  additionally writes `build-evidence.sev-snp-report.bin` on a real
  SEV-SNP guest. `scripts/local-mainnet-build.sh` binds this to the
  owner's height-953383 mainnet snapshot and writes only to fresh
  timestamped directories under `/Volumes/Bitcoin`.

This is a standalone cargo workspace (NOT a member of the repo root
workspace) pinned to the repo's vendored crate versions, so it builds
offline here today and can be lifted into its own repository unchanged.

## Phase 1 — snapshot verification + builder binary (plain host)

Goal: a `pir-attested-builder` binary that runs on any host (no enclave
yet): ingest snapshot → verify muhash → run build pipeline → emit
signed bundle.

1. **`dumptxoutset` parser + coin serialization** (new crate
   `utxosnapshot/`): parse Core's snapshot format (v2, Core ≥28:
   magic/version header, per-tx coin groups with compressed coins), then
   reproduce the exact per-coin bytes Core feeds `MuHash3072::Insert`
   in `gettxoutsetinfo` (`kernel/coinstats.cpp::TxOutSer` in Core v31):
   `COutPoint ‖ uint32(height·2 + coinbase) LE ‖ CTxOut`, where
   `CTxOut` is normal transaction-output serialization
   (`amount i64 LE ‖ CompactSize(scriptPubKey.len) ‖ scriptPubKey`).
   The snapshot body itself stores `Coin` in compressed form, so the
   verifier must decode Core's VARINT, amount compression, and 6-case
   script compression before hashing. Port test vectors from Core's
   `compress_tests.cpp` / `serialize_tests.cpp`, then a golden
   end-to-end test against a tiny regtest snapshot (see "Tasks needing
   the node").
2. **Pipeline ingestion refactor** (in the main repo, `build/`): the
   gen stages currently read hardcoded `/Volumes/Bitcoin/...` paths via
   mmap. Introduce a streaming input abstraction (trait over
   file/stdin/vsock) and a `--data-dir`-style configuration so the same
   stage code runs on a workstation, a server, and (later) inside the
   enclave. Memory budget: keep the existing partition-by-prefix
   design; target ≤64 GB peak so the enclave parent doesn't need to be
   exotic.
3. **Builder binary**: snapshot in → muhash verify (sharded via
   `combine()`) → run gen_0…gen_4 → collect super-roots → construct
   `RootBundlePayload` → sign → emit bundle + tables. Hard-fail on
   muhash mismatch, well before any table is written.
4. **`params_hash` definition**: canonical little-endian blob of every
   layout-affecting parameter in `pir-core/src/params.rs` + format
   versions. Document field order in `rootbundle`'s docs; add a
   cross-check test against `pir-core`.

Exit criteria: builder reproduces the production database byte-for-byte
from a snapshot on a clean host (two runs, two machines, same roots),
and the signed bundle's muhash matches `gettxoutsetinfo muhash` from an
independent node.

## Phase 2 — client strict mode (k-of-n verification)

This is exactly the "strict verification mode" follow-up scoped in
`docs/CODE_REVIEW_2026-06.md`, with the trusted root source being the
bundle instead of attested `manifest_roots`:

1. Serve the latest `SignedRootBundle` (e.g. alongside tree-tops /
   `databases.toml`; the transport doesn't need to be trusted).
2. Client pins: builder pubkeys + threshold + expected `params_hash` +
   network magic (next to the SEV pins in `web/src/attest-pin.ts`).
3. Plumb the quorum-verified roots into `merkle_verify.rs` /
   `onion_merkle.rs` / the TS `verifySubTree`, replacing "trust the
   server's own tree-tops root" — fail closed in strict mode, advisory
   badge otherwise (keeps unattested demo servers working).
4. Each delta gets its own bundle (`BuildKind::Delta`, from/to
   anchors); the sync planner checks the delta bundle chain is
   contiguous from the snapshot anchor.

Ship order note: Phases 1+2 deliver real value with ZERO enclave work —
signatures from your existing build hosts already kill the
"forged-but-self-consistent database" attack for clients who pin your
keys. Everything after this only upgrades *who* signs.

## Phase 3 — TEE builder (SEV-SNP / TDX / Nitro)

1. **Architecture**: untrusted host fetches the snapshot and streams it
   into the confidential guest (vsock or the platform's equivalent);
   the guest verifies muhash, builds, streams tables back out
   (untrusted — clients verify them against the signed roots anyway),
   and emits the signed bundle. The ONLY trust-bearing outputs are the
   bundle and the once-per-generation attestation evidence.
2. **Key handling**: Ed25519 builder key generated inside the TEE at
   first boot; pubkey bound into the platform quote/report user data.
   For SEV-SNP/TDX this means report-data binding; for Nitro it is the
   attestation document `public_key`/user-data path. Decide persistence:
   ephemeral per-build keys (rotate the pin with every guest
   generation, simplest) vs. platform sealing/KMS (operational
   complexity; defer).
3. **Reproducible guest image**: build the measured guest image from the
   nix derivation, same discipline as `nix build .#unified-server` / the
   Tier-3 UKI. Publish the platform measurement next to the existing
   pins; auditors check the attestation evidence chains to the platform
   root and binds the expected builder pubkey.
4. **Memory**: choose a SEV-SNP/TDX/Nitro host class with enough
   encrypted guest RAM for the ≤64 GB pipeline budget from Phase 1;
   tighten later if cost matters.

## Phase 4 — builder diversity

- Second builder on the VPSBG SEV-SNP box (vendor diversity: AMD +
  AWS), reusing the Phase 1 binary under the existing measured-boot
  pipeline.
- Optionally certify builder keys with the existing Tier-1 operator key
  (`pir-identity` `IdentityCert` pattern) so builder-key rotation
  doesn't require client redeploys.
- Recruit ≥1 external operator when possible; raise threshold to 2-of-3.
- Future: the ZK build proof (see conversation history / earlier
  analysis) slots in as just another signer over the same payload.

## Tasks needing the owner's Bitcoin node (once connected)

1. `bitcoin-cli gettxoutsetinfo muhash` at the intended anchor height —
   first real pin, and the integration-test expectation.
2. `bitcoin-cli dumptxoutset <file> rollback=<height>` (Core ≥28) — the
   Phase 1 input. Record Core version + snapshot sha256.
3. **Golden vectors for `utxosnapshot`**: a regtest node with a handful
   of blocks → `dumptxoutset` + `gettxoutsetinfo muhash` → tiny
   committed fixture that exercises parser + coin serialization + muhash
   end-to-end. This is the single most valuable test in the whole plan.
4. Re-run `gen_1_onion` and record the dust/whale skip counts the build
   prints (they were never persisted) — they size the documented filter
   and belong in the bundle docs.

## Repository split

This directory is the seam: it has no path dependencies on the parent
workspace and pins vendored crate versions. When the new repo exists
(suggested: `Bitcoin-PIR/attested-builder`), move it with history
(`git filter-repo --subdirectory-filter attested-builder` or plain `git
mv` + fresh history), then vendor or fetch deps there. The main repo
keeps: the pipeline refactor (Phase 1 step 2) and the client strict
mode (Phase 2), which touch existing crates.

## Decision log

- 2026-06-12 — chose signed-bundle + TEE path over ZK (practicality);
  full-set muhash (not filtered) with filter params bound in the
  bundle; clients verify plain k-of-n Ed25519, attestation docs are
  auditor-level.

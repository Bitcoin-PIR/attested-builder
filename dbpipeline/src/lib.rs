//! Deterministic build-pipeline stages for attested BitcoinPIR roots.
//!
//! Every stage builds the DB V3 format: 32-byte `SHA-256(scriptPubKey)`
//! script keys, keyed SHA-256 fingerprint tags, anchored cuckoo tables and
//! the in-bin OnionPIR Merkle ([`build_onion_merkle_v3`]). Group write order
//! is deterministic: script keys are sorted inside each partition before
//! writing.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

mod bucket_merkle;
mod cuckoo;
mod delta;
mod external_sort;
mod grouping;
mod onion_v3;
mod schema;

pub use onion_v3::{
    build_onion_merkle_v3, inspect_full_build_onion_layout_v3, OnionMerkleV3BuildReport,
};
use schema::{compute_tag_v3, cuckoo_hash_v3, derive_groups_3_v3, GROUP_SORT_RECORD_SIZE_V3};
pub use schema::{
    record_schema_marker, refuse_stale_schema_marker, require_schema_marker, schema_marker_path,
    ANCHOR_MAGIC_V3_DELTA_XOR, ANCHOR_MAGIC_V3_SNAPSHOT_XOR, FLAT_UTXO_ENTRY_SIZE_V3,
    INDEX_RECORD_SIZE_V3, ONION_INDEX_RECORD_SIZE_V3, ONION_IN_BIN_MERKLE_LEVELS,
    ONION_MERKLE_PATH_BYTES, SCRIPT_HASH_SIZE_V3,
};

pub const TXID_SIZE: usize = 32;
pub const CHUNK_SIZE: usize = 40;
pub const DUST_THRESHOLD_SATS: u64 = 576;
pub const MAX_UTXOS_PER_SPK: usize = 100;
pub const TOP_N: usize = 100;

pub const UTXO_CHUNKS_FILENAME: &str = "utxo_chunks_nodust.bin";
pub const UTXO_CHUNKS_INDEX_FILENAME: &str = "utxo_chunks_index_nodust.bin";
pub const TOP100_FILENAME: &str = "top100_addresses.bin";
pub const WHALES_FILENAME: &str = "whale_addresses.txt";
pub const INDEX_CUCKOO_FILENAME: &str = "batch_pir_cuckoo.bin";
pub const CHUNK_CUCKOO_FILENAME: &str = "chunk_pir_cuckoo.bin";
pub const DELTA_GROUPED_FILENAME: &str = "delta_grouped.bin";
pub const DELTA_CHUNKS_FILENAME: &str = "delta_chunks.bin";
pub const DELTA_INDEX_FILENAME: &str = "delta_index.bin";

pub const INDEX_K: usize = 75;
pub const INDEX_PBC_HASHES: usize = 3;
pub const INDEX_SLOTS_PER_BIN: usize = 4;
pub const INDEX_CUCKOO_HASHES: usize = 2;
pub const INDEX_SLOT_SIZE: usize = 13;
pub const INDEX_CUCKOO_HEADER_SIZE: usize = 40;
/// Base of the INDEX cuckoo header magic; a table's magic is this value
/// XOR [`ANCHOR_MAGIC_V3_SNAPSHOT_XOR`] or [`ANCHOR_MAGIC_V3_DELTA_XOR`].
pub const INDEX_CUCKOO_MAGIC: u64 = 0xBA7C_C000_C000_0004;

pub const CHUNK_K: usize = 80;
pub const CHUNK_PBC_HASHES: usize = 3;
pub const CHUNK_SLOTS_PER_BIN: usize = 3;
pub const CHUNK_CUCKOO_HASHES: usize = 2;
pub const CHUNK_SLOT_SIZE: usize = 4 + CHUNK_SIZE;
pub const CHUNK_CUCKOO_HEADER_SIZE: usize = 32;
/// Base of the CHUNK cuckoo header magic; see [`INDEX_CUCKOO_MAGIC`].
pub const CHUNK_CUCKOO_MAGIC: u64 = 0xBA7C_C000_C000_0002;
pub const CHAIN_ANCHOR_BYTES: usize = 36;
pub const DELTA_ANCHOR_BYTES: usize = CHAIN_ANCHOR_BYTES * 2;

pub const MERKLE_ARITY: usize = 8;
pub const MERKLE_HASH_SIZE: usize = 32;
pub const MERKLE_SIB_ROW_SIZE: usize = MERKLE_ARITY * MERKLE_HASH_SIZE;
pub const MERKLE_TREE_TOP_THRESHOLD: usize = 1024;
pub const MERKLE_BUCKET_TREE_TOPS_FILENAME: &str = "merkle_bucket_tree_tops.bin";
pub const MERKLE_BUCKET_ROOTS_FILENAME: &str = "merkle_bucket_roots.bin";
pub const MERKLE_BUCKET_ROOT_FILENAME: &str = "merkle_bucket_root.bin";

pub const ONION_PACKED_ENTRIES_FILENAME: &str = "onion_packed_entries.bin";
pub const ONION_INDEX_FILENAME: &str = "onion_index.bin";
pub const ONION_CHUNK_CUCKOO_FILENAME: &str = "onion_chunk_cuckoo.bin";
pub const ONION_INDEX_BINS_FILENAME: &str = "onion_index_bins.bin";
pub const ONION_INDEX_META_FILENAME: &str = "onion_index_meta.bin";
pub const DEFAULT_ONION_ENTRY_SIZE: usize = 7_680;
pub const ONION_WHALE_FLAG: u8 = 0x40;
pub const ONION_INDEX_SLOT_SIZE: usize = 8 + 4 + 2 + 1;
pub const ONION_INDEX_CUCKOO_HASHES: usize = 2;
pub const ONION_INDEX_META_HEADER_SIZE: usize = 44;
/// Base of the Onion INDEX meta header magic; see [`INDEX_CUCKOO_MAGIC`].
pub const ONION_INDEX_META_MAGIC: u64 = 0xBA7C_0010_0000_0002;
pub const ONION_DATA_CUCKOO_HASHES: usize = 6;
pub const ONION_DATA_CUCKOO_HEADER_SIZE: usize = 36;
/// Base of the Onion CHUNK cuckoo header magic; see [`INDEX_CUCKOO_MAGIC`].
pub const ONION_DATA_CUCKOO_MAGIC: u64 = 0xBA7C_0010_0000_0001;
pub const ONION_MERKLE_TREE_TOPS_FILENAME: &str = "merkle_onion_tree_tops.bin";
pub const ONION_MERKLE_ROOTS_FILENAME: &str = "merkle_onion_roots.bin";
pub const ONION_MERKLE_ROOT_FILENAME: &str = "merkle_onion_root.bin";

const ZERO_PAD: [u8; CHUNK_SIZE] = [0u8; CHUNK_SIZE];
const ZERO_HASH: Hash256 = [0u8; MERKLE_HASH_SIZE];
const CUCKOO_LOAD_FACTOR: f64 = 0.95;
const CUCKOO_MAX_KICKS: usize = 10_000;
const EMPTY: u32 = u32::MAX;
const GOLDEN_RATIO: u64 = 0x9e3779b97f4a7c15;
const CUCKOO_KEY_MIX: u64 = 0x517cc1b727220a95;

type Hash256 = [u8; MERKLE_HASH_SIZE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderAnchorBytes {
    Snapshot([u8; CHAIN_ANCHOR_BYTES]),
    Delta([u8; DELTA_ANCHOR_BYTES]),
}

impl HeaderAnchorBytes {
    fn len(&self) -> usize {
        match self {
            HeaderAnchorBytes::Snapshot(_) => CHAIN_ANCHOR_BYTES,
            HeaderAnchorBytes::Delta(_) => DELTA_ANCHOR_BYTES,
        }
    }

    fn write_to<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        match self {
            HeaderAnchorBytes::Snapshot(bytes) => writer.write_all(bytes),
            HeaderAnchorBytes::Delta(bytes) => writer.write_all(bytes),
        }
    }
}

#[derive(Debug)]
pub enum PipelineError {
    Io(io::Error),
    InvalidPartitions(usize),
    OutputExists(PathBuf),
    ChunkIdOverflow(u64),
    ChunkCountOverflow {
        script_hash: Vec<u8>,
        chunks: usize,
    },
    InvalidOnionEntrySize(usize),
    OnionEntryIdOverflow(u64),
    OnionSpanOverflow {
        script_hash: Vec<u8>,
        bytes: usize,
        entries: usize,
    },
    InvalidOnionPackedSize {
        bytes: u64,
        entry_size: usize,
    },
    InvalidOnionIndexEntrySize {
        entry_size: usize,
        slot_size: usize,
    },
    InvalidChunksSize {
        bytes: u64,
    },
    InvalidDeltaFormat {
        path: PathBuf,
        reason: String,
    },
    CuckooInsertFailed {
        group_id: usize,
        local_index: usize,
    },
    InvalidCuckooHeader {
        path: PathBuf,
        reason: String,
    },
    InvalidCuckooBody {
        path: PathBuf,
        expected_bytes: u64,
        actual_bytes: u64,
    },
    InvalidExistingOnionLayout(String),
    /// A record file whose length is not a whole number of records.
    InvalidRecordFileSize {
        what: &'static str,
        bytes: u64,
        record_size: usize,
    },
    /// An input that is not a DB V3 artifact.
    SchemaMismatch {
        path: PathBuf,
        reason: String,
    },
    /// DB V3 seeds, tags and header magics derive from the chain anchor.
    SchemaRequiresAnchor,
    /// Two script keys of one PBC group have the same fingerprint tag.
    SharedIndexTag {
        table: &'static str,
        group_id: usize,
        tag: u64,
    },
    /// A script key has the fingerprint tag 0, the marker of an empty slot.
    ZeroIndexTag {
        table: &'static str,
        group_id: usize,
    },
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PipelineError::Io(e) => write!(f, "I/O error: {e}"),
            PipelineError::InvalidPartitions(n) => write!(f, "partitions must be >= 1, got {n}"),
            PipelineError::OutputExists(path) => {
                write!(f, "output already exists: {}", path.display())
            }
            PipelineError::ChunkIdOverflow(id) => write!(f, "chunk id overflows u32: {id}"),
            PipelineError::ChunkCountOverflow {
                script_hash,
                chunks,
            } => write!(
                f,
                "serialized group {} needs {chunks} chunks, exceeds u8",
                hex::encode(script_hash)
            ),
            PipelineError::InvalidOnionEntrySize(size) => write!(
                f,
                "onion entry size must be in 1..={}; got {size}",
                u16::MAX
            ),
            PipelineError::OnionEntryIdOverflow(id) => {
                write!(f, "onion entry id overflows u32: {id}")
            }
            PipelineError::OnionSpanOverflow {
                script_hash,
                bytes,
                entries,
            } => write!(
                f,
                "serialized onion group {} is {bytes} bytes and needs {entries} entries, exceeds u8",
                hex::encode(script_hash)
            ),
            PipelineError::InvalidOnionPackedSize { bytes, entry_size } => write!(
                f,
                "packed Onion file size {bytes} is not divisible by entry size {entry_size}"
            ),
            PipelineError::InvalidOnionIndexEntrySize {
                entry_size,
                slot_size,
            } => write!(
                f,
                "onion index entry size {entry_size} cannot fit one {slot_size}-byte index slot"
            ),
            PipelineError::InvalidChunksSize { bytes } => {
                write!(
                    f,
                    "chunks file size {bytes} is not divisible by {CHUNK_SIZE}"
                )
            }
            PipelineError::InvalidDeltaFormat { path, reason } => {
                write!(f, "invalid delta file {}: {reason}", path.display())
            }
            PipelineError::CuckooInsertFailed {
                group_id,
                local_index,
            } => write!(
                f,
                "cuckoo insertion failed for local entry {local_index} in group {group_id}"
            ),
            PipelineError::InvalidCuckooHeader { path, reason } => {
                write!(f, "invalid cuckoo header {}: {reason}", path.display())
            }
            PipelineError::InvalidCuckooBody {
                path,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid cuckoo body {}: expected {expected_bytes} bytes, got {actual_bytes}",
                path.display()
            ),
            PipelineError::InvalidExistingOnionLayout(reason) => {
                write!(f, "invalid existing OnionPIR layout: {reason}")
            }
            PipelineError::InvalidRecordFileSize {
                what,
                bytes,
                record_size,
            } => write!(
                f,
                "{what} file size {bytes} is not divisible by {record_size}"
            ),
            PipelineError::SchemaMismatch { path, reason } => {
                write!(f, "{} {reason}", path.display())
            }
            PipelineError::SchemaRequiresAnchor => write!(
                f,
                "DB V3 requires a chain or delta anchor to select its seeds and header magic"
            ),
            PipelineError::SharedIndexTag {
                table,
                group_id,
                tag,
            } => write!(
                f,
                "[{table}] PBC group {group_id}: two script keys share the fingerprint tag \
                 {tag:016x}; a client could not tell their slots apart. DB V3 tags depend on \
                 the anchor block: build at another height."
            ),
            PipelineError::ZeroIndexTag { table, group_id } => write!(
                f,
                "[{table}] PBC group {group_id}: a script key has the fingerprint tag 0 (an \
                 empty slot). DB V3 tags depend on the anchor block: build at another height."
            ),
        }
    }
}

impl std::error::Error for PipelineError {}

impl From<io::Error> for PipelineError {
    fn from(e: io::Error) -> Self {
        PipelineError::Io(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoChunkBuildOptions {
    pub partitions: usize,
    pub dust_threshold_sats: u64,
    pub max_utxos_per_spk: usize,
}

impl Default for UtxoChunkBuildOptions {
    fn default() -> Self {
        Self {
            partitions: 4,
            dust_threshold_sats: DUST_THRESHOLD_SATS,
            max_utxos_per_spk: MAX_UTXOS_PER_SPK,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoChunkBuildReport {
    pub input_entries: u64,
    pub dust_utxos_skipped: u64,
    pub whale_spks_excluded: u64,
    pub groups_written: u64,
    pub index_entries: u64,
    pub chunks_written: u64,
    pub chunks_file_bytes: u64,
    pub index_file_bytes: u64,
    pub data_bytes: u64,
    pub padding_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionPackOptions {
    pub partitions: usize,
    pub dust_threshold_sats: u64,
    pub max_utxos_per_spk: usize,
    pub entry_size: usize,
}

impl Default for OnionPackOptions {
    fn default() -> Self {
        Self {
            partitions: 4,
            dust_threshold_sats: DUST_THRESHOLD_SATS,
            max_utxos_per_spk: MAX_UTXOS_PER_SPK,
            entry_size: DEFAULT_ONION_ENTRY_SIZE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionPackReport {
    pub input_entries: u64,
    pub dust_utxos_skipped: u64,
    pub whale_spks_excluded: u64,
    pub groups_packed: u64,
    pub onion_entries: u64,
    pub packed_file_bytes: u64,
    pub index_file_bytes: u64,
    pub data_bytes: u64,
    pub padding_bytes: u64,
    pub max_serialized_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionDataCuckooOptions {
    pub master_seed: u64,
    pub snapshot_anchor: Option<[u8; CHAIN_ANCHOR_BYTES]>,
    pub delta_anchor: Option<[u8; DELTA_ANCHOR_BYTES]>,
    pub entry_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionDataCuckooBuildReport {
    pub packed_entries: u64,
    pub bins_per_table: u32,
    pub output_bytes: u64,
    pub total_placements: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionIndexCuckooOptions {
    pub master_seed: u64,
    pub tag_seed: u64,
    pub snapshot_anchor: Option<[u8; CHAIN_ANCHOR_BYTES]>,
    pub delta_anchor: Option<[u8; DELTA_ANCHOR_BYTES]>,
    pub entry_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionIndexCuckooBuildReport {
    pub index_entries: u64,
    pub non_whale_entries: u64,
    pub bins_per_table: u32,
    pub slots_per_bin: u16,
    pub raw_bins_file_bytes: u64,
    pub meta_file_bytes: u64,
    pub total_placements: u64,
}

/// Layout recovered from, and cryptographically checked against, a completed
/// OnionPIR artifact directory. This is intentionally derived from final
/// files rather than build logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionLayout {
    pub total_packed_entries: u32,
    pub entry_size: u32,
    pub index_bins_per_table: u32,
    pub chunk_bins_per_table: u32,
    pub index_master_seed: u64,
    pub index_tag_seed: u64,
    pub chunk_master_seed: u64,
    pub anchor_bytes: Vec<u8>,
    pub onion_super_root: [u8; MERKLE_HASH_SIZE],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexCuckooOptions {
    pub master_seed: u64,
    pub tag_seed: u64,
    pub snapshot_anchor: Option<[u8; CHAIN_ANCHOR_BYTES]>,
    pub delta_anchor: Option<[u8; DELTA_ANCHOR_BYTES]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexCuckooBuildReport {
    pub index_entries: u64,
    pub bins_per_table: u32,
    pub slots_per_table: u64,
    pub output_bytes: u64,
    pub total_placements: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkCuckooOptions {
    pub master_seed: u64,
    pub snapshot_anchor: Option<[u8; CHAIN_ANCHOR_BYTES]>,
    pub delta_anchor: Option<[u8; DELTA_ANCHOR_BYTES]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkCuckooBuildReport {
    pub chunks: u64,
    pub bins_per_table: u32,
    pub slots_per_table: u64,
    pub output_bytes: u64,
    pub total_placements: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaBuildOptions {
    pub dust_threshold_sats: u64,
}

impl Default for DeltaBuildOptions {
    fn default() -> Self {
        Self {
            dust_threshold_sats: DUST_THRESHOLD_SATS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaBuildReport {
    pub from_entries: u64,
    pub to_entries: u64,
    pub unchanged_entries: u64,
    pub spent_entries: u64,
    pub created_entries: u64,
    pub dust_created_skipped: u64,
    pub scripts_changed: u64,
    pub grouped_file_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaChunkBuildReport {
    pub scripts: u64,
    pub chunks_written: u64,
    pub index_entries: u64,
    pub skipped_too_large: u64,
    pub chunks_file_bytes: u64,
    pub index_file_bytes: u64,
    pub data_bytes: u64,
    pub padding_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaOnionPackReport {
    pub scripts: u64,
    pub groups_packed: u64,
    pub whale_spks_excluded: u64,
    pub onion_entries: u64,
    pub packed_file_bytes: u64,
    pub index_file_bytes: u64,
    pub data_bytes: u64,
    pub padding_bytes: u64,
    pub max_serialized_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketMerkleBuildReport {
    pub index_bins_per_table: u32,
    pub chunk_bins_per_table: u32,
    pub index_sibling_levels: Vec<u32>,
    pub chunk_sibling_levels: Vec<u32>,
    pub tree_count: u32,
    pub tree_tops_file_bytes: u64,
    pub roots_file_bytes: u64,
    pub super_root: [u8; MERKLE_HASH_SIZE],
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BucketMerkleOptions {
    pub root_only: bool,
}

#[derive(Debug, Clone)]
struct FlatEntry<const K: usize> {
    script_hash: [u8; K],
    txid: [u8; TXID_SIZE],
    vout: u32,
    amount: u64,
    height: u32,
}

#[derive(Clone)]
struct ShortenedEntry {
    txid: [u8; TXID_SIZE],
    vout: u32,
    amount: u64,
    height: u32,
}

type TopEntry<const K: usize> = (usize, [u8; K], [u8; TXID_SIZE], u32);

#[derive(Debug, Clone)]
struct CuckooTableMeta {
    bins_per_table: usize,
    header_size: usize,
}

/// Flat UTXO record of a `K`-byte script key: key, txid(32), vout(4),
/// amount(8), height(4).
const fn flat_entry_size<const K: usize>() -> usize {
    K + 48
}

fn flat_size_error<const K: usize>(bytes: u64) -> PipelineError {
    PipelineError::InvalidRecordFileSize {
        what: "flat UTXO",
        bytes,
        record_size: flat_entry_size::<K>(),
    }
}

#[derive(Debug, Clone)]
struct PerGroupTree {
    levels: Vec<Vec<Hash256>>,
    root: Hash256,
}

/// Group the flat UTXO set by script key into the CHUNK file, the 37-byte
/// INDEX records (marked DB V3), the top-100 list and the whale list. The
/// flat input must carry the DB V3 marker.
pub fn build_utxo_chunks(
    flat_utxo_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &UtxoChunkBuildOptions,
) -> Result<UtxoChunkBuildReport, PipelineError> {
    if options.partitions == 0 {
        return Err(PipelineError::InvalidPartitions(options.partitions));
    }

    let flat_utxo_path = flat_utxo_path.as_ref();
    let out_dir = out_dir.as_ref();
    require_schema_marker(flat_utxo_path)?;
    std::fs::create_dir_all(out_dir)?;

    let chunks_path = out_dir.join(UTXO_CHUNKS_FILENAME);
    let index_path = out_dir.join(UTXO_CHUNKS_INDEX_FILENAME);
    let top_path = out_dir.join(TOP100_FILENAME);
    let whales_path = out_dir.join(WHALES_FILENAME);
    for path in [&chunks_path, &index_path, &top_path, &whales_path] {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }
    refuse_stale_schema_marker(&index_path)?;

    let chunks_tmp = temp_path(&chunks_path);
    let index_tmp = temp_path(&index_path);
    let top_tmp = temp_path(&top_path);
    let whales_tmp = temp_path(&whales_path);
    for path in [&chunks_tmp, &index_tmp, &top_tmp, &whales_tmp] {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }

    let result = build_utxo_chunks_inner::<SCRIPT_HASH_SIZE_V3, GROUP_SORT_RECORD_SIZE_V3>(
        flat_utxo_path,
        options,
        &chunks_tmp,
        &index_tmp,
        &top_tmp,
        &whales_tmp,
    );

    match result {
        Ok(report) => {
            record_schema_marker(&index_path)?;
            std::fs::rename(&chunks_tmp, &chunks_path)?;
            std::fs::rename(&index_tmp, &index_path)?;
            std::fs::rename(&top_tmp, &top_path)?;
            std::fs::rename(&whales_tmp, &whales_path)?;
            Ok(report)
        }
        Err(e) => {
            for path in [&chunks_tmp, &index_tmp, &top_tmp, &whales_tmp] {
                let _ = std::fs::remove_file(path);
            }
            Err(e)
        }
    }
}

/// Pack the script groups of the flat UTXO set into OnionPIR entries. A
/// packed entry keeps its last 256 bytes zero for the Merkle path
/// [`build_onion_merkle_v3`] writes, and the Onion INDEX records are 39
/// bytes and marked DB V3. The flat input must carry the DB V3 marker.
pub fn build_onion_pack(
    flat_utxo_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &OnionPackOptions,
) -> Result<OnionPackReport, PipelineError> {
    if options.partitions == 0 {
        return Err(PipelineError::InvalidPartitions(options.partitions));
    }
    validate_onion_entry_size(options.entry_size)?;
    let payload_size = schema::onion_payload_size(options.entry_size)?;

    let flat_utxo_path = flat_utxo_path.as_ref();
    let out_dir = out_dir.as_ref();
    require_schema_marker(flat_utxo_path)?;
    std::fs::create_dir_all(out_dir)?;

    let packed_path = out_dir.join(ONION_PACKED_ENTRIES_FILENAME);
    let index_path = out_dir.join(ONION_INDEX_FILENAME);
    for path in [&packed_path, &index_path] {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }
    refuse_stale_schema_marker(&index_path)?;

    let packed_tmp = temp_path(&packed_path);
    let index_tmp = temp_path(&index_path);
    for path in [&packed_tmp, &index_tmp] {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }

    let result = build_onion_pack_inner::<SCRIPT_HASH_SIZE_V3, GROUP_SORT_RECORD_SIZE_V3>(
        flat_utxo_path,
        options,
        payload_size,
        &packed_tmp,
        &index_tmp,
    );
    match result {
        Ok(report) => {
            record_schema_marker(&index_path)?;
            std::fs::rename(&packed_tmp, &packed_path)?;
            std::fs::rename(&index_tmp, &index_path)?;
            Ok(report)
        }
        Err(e) => {
            for path in [&packed_tmp, &index_tmp] {
                let _ = std::fs::remove_file(path);
            }
            Err(e)
        }
    }
}

/// Place the packed OnionPIR entries in the CHUNK cuckoo table. The packed
/// entries carry no script key: the Onion INDEX records written beside them
/// by the packing stage do, and their marker is the one checked. The CHUNK
/// Merkle tree is over the packed entries ([`build_onion_merkle_v3`]).
pub fn build_onion_data_cuckoo(
    packed_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &OnionDataCuckooOptions,
) -> Result<OnionDataCuckooBuildReport, PipelineError> {
    validate_onion_entry_size(options.entry_size)?;
    schema::onion_payload_size(options.entry_size)?;

    let packed_path = packed_path.as_ref();
    let out_dir = out_dir.as_ref();
    schema::require_sibling_schema_marker(packed_path)?;
    std::fs::create_dir_all(out_dir)?;

    let cuckoo_path = out_dir.join(ONION_CHUNK_CUCKOO_FILENAME);
    let output_paths = [cuckoo_path.clone()];
    for path in &output_paths {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }
    for path in &output_paths {
        let tmp = temp_path(path);
        if tmp.exists() {
            return Err(PipelineError::OutputExists(tmp));
        }
    }

    let result = build_onion_data_cuckoo_inner(packed_path, options, &temp_path(&cuckoo_path));
    match result {
        Ok(report) => {
            for path in output_paths {
                std::fs::rename(temp_path(&path), path)?;
            }
            Ok(report)
        }
        Err(e) => {
            for path in output_paths {
                let _ = std::fs::remove_file(temp_path(&path));
            }
            Err(e)
        }
    }
}

/// Build the OnionPIR INDEX bins and their meta header. A bin holds
/// `(entry_size - 256) / 15` slots and keeps its last 256 bytes zero for the
/// Merkle path; the build refuses a PBC group in which two script keys share
/// a fingerprint tag.
pub fn build_onion_index_cuckoo(
    index_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &OnionIndexCuckooOptions,
) -> Result<OnionIndexCuckooBuildReport, PipelineError> {
    validate_onion_entry_size(options.entry_size)?;
    onion_index_slots_per_bin(schema::onion_payload_size(options.entry_size)?)?;

    let index_path = index_path.as_ref();
    let out_dir = out_dir.as_ref();
    require_schema_marker(index_path)?;
    std::fs::create_dir_all(out_dir)?;

    let bins_path = out_dir.join(ONION_INDEX_BINS_FILENAME);
    let meta_path = out_dir.join(ONION_INDEX_META_FILENAME);
    let output_paths = [bins_path.clone(), meta_path.clone()];
    for path in &output_paths {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }
    for path in &output_paths {
        let tmp = temp_path(path);
        if tmp.exists() {
            return Err(PipelineError::OutputExists(tmp));
        }
    }

    let result = build_onion_index_cuckoo_inner(
        index_path,
        options,
        &temp_path(&bins_path),
        &temp_path(&meta_path),
    );
    match result {
        Ok(report) => {
            for path in output_paths {
                std::fs::rename(temp_path(&path), path)?;
            }
            Ok(report)
        }
        Err(e) => {
            for path in output_paths {
                let _ = std::fs::remove_file(temp_path(&path));
            }
            Err(e)
        }
    }
}

/// The grouped delta between two flat UTXO sets. Both flat inputs must
/// carry the DB V3 marker. The grouped delta has 32-byte script keys; the
/// file has no header and no key width in it, so it is marked.
pub fn build_grouped_delta_from_flat_sets(
    from_flat_utxo_path: impl AsRef<Path>,
    to_flat_utxo_path: impl AsRef<Path>,
    out_grouped_delta_path: impl AsRef<Path>,
    options: &DeltaBuildOptions,
) -> Result<DeltaBuildReport, PipelineError> {
    let from_flat_utxo_path = from_flat_utxo_path.as_ref();
    let to_flat_utxo_path = to_flat_utxo_path.as_ref();
    let out_grouped_delta_path = out_grouped_delta_path.as_ref();
    require_schema_marker(from_flat_utxo_path)?;
    require_schema_marker(to_flat_utxo_path)?;
    if out_grouped_delta_path.exists() {
        return Err(PipelineError::OutputExists(
            out_grouped_delta_path.to_path_buf(),
        ));
    }
    refuse_stale_schema_marker(out_grouped_delta_path)?;
    let tmp = temp_path(out_grouped_delta_path);
    if tmp.exists() {
        return Err(PipelineError::OutputExists(tmp));
    }

    let result = delta::build(from_flat_utxo_path, to_flat_utxo_path, &tmp, options);

    match result {
        Ok(report) => {
            record_schema_marker(out_grouped_delta_path)?;
            std::fs::rename(&tmp, out_grouped_delta_path)?;
            Ok(report)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// The CHUNK file and INDEX records of a grouped delta: 32-byte keys in the
/// grouped delta and 37-byte INDEX records, both marked DB V3.
pub fn build_delta_chunks(
    grouped_delta_path: impl AsRef<Path>,
    chunks_path: impl AsRef<Path>,
    index_path: impl AsRef<Path>,
) -> Result<DeltaChunkBuildReport, PipelineError> {
    let grouped_delta_path = grouped_delta_path.as_ref();
    let chunks_path = chunks_path.as_ref();
    let index_path = index_path.as_ref();
    require_schema_marker(grouped_delta_path)?;
    for path in [chunks_path, index_path] {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.to_path_buf()));
        }
    }
    refuse_stale_schema_marker(index_path)?;
    let chunks_tmp = temp_path(chunks_path);
    let index_tmp = temp_path(index_path);
    for path in [&chunks_tmp, &index_tmp] {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }

    let result = build_delta_chunks_inner(grouped_delta_path, &chunks_tmp, &index_tmp);
    match result {
        Ok(report) => {
            record_schema_marker(index_path)?;
            std::fs::rename(&chunks_tmp, chunks_path)?;
            std::fs::rename(&index_tmp, index_path)?;
            Ok(report)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&chunks_tmp);
            let _ = std::fs::remove_file(&index_tmp);
            Err(e)
        }
    }
}

/// Pack the script groups of a grouped delta into OnionPIR entries. As in
/// [`build_onion_pack`], a packed entry keeps its last 256 bytes zero for its
/// Merkle path and the Onion INDEX records are 39 bytes and marked DB V3.
pub fn build_delta_onion_pack(
    grouped_delta_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &OnionPackOptions,
) -> Result<DeltaOnionPackReport, PipelineError> {
    validate_onion_entry_size(options.entry_size)?;
    let payload_size = schema::onion_payload_size(options.entry_size)?;

    let grouped_delta_path = grouped_delta_path.as_ref();
    let out_dir = out_dir.as_ref();
    require_schema_marker(grouped_delta_path)?;
    std::fs::create_dir_all(out_dir)?;

    let packed_path = out_dir.join(ONION_PACKED_ENTRIES_FILENAME);
    let index_path = out_dir.join(ONION_INDEX_FILENAME);
    for path in [&packed_path, &index_path] {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }
    refuse_stale_schema_marker(&index_path)?;
    let packed_tmp = temp_path(&packed_path);
    let index_tmp = temp_path(&index_path);
    for path in [&packed_tmp, &index_tmp] {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
    }

    let result = build_delta_onion_pack_inner(
        grouped_delta_path,
        &packed_tmp,
        &index_tmp,
        options,
        payload_size,
    );
    match result {
        Ok(report) => {
            record_schema_marker(&index_path)?;
            std::fs::rename(&packed_tmp, packed_path)?;
            std::fs::rename(&index_tmp, index_path)?;
            Ok(report)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&packed_tmp);
            let _ = std::fs::remove_file(&index_tmp);
            Err(e)
        }
    }
}

/// The DPF/HarmonyPIR INDEX cuckoo table: reads 37-byte records, places
/// them with the DB V3 hashes, writes keyed SHA-256 tags under the DB V3
/// header magic, and refuses a PBC group in which two script keys share a
/// fingerprint tag.
pub fn build_index_cuckoo(
    index_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    options: &IndexCuckooOptions,
) -> Result<IndexCuckooBuildReport, PipelineError> {
    let index_path = index_path.as_ref();
    let output_path = output_path.as_ref();
    require_schema_marker(index_path)?;
    if output_path.exists() {
        return Err(PipelineError::OutputExists(output_path.to_path_buf()));
    }
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = temp_path(output_path);
    if tmp_path.exists() {
        return Err(PipelineError::OutputExists(tmp_path));
    }

    let result = cuckoo::build_index(index_path, &tmp_path, options);
    match result {
        Ok(report) => {
            std::fs::rename(&tmp_path, output_path)?;
            Ok(report)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

/// The DPF/HarmonyPIR CHUNK cuckoo table. Chunks carry no script key: the
/// INDEX records written beside them must carry the DB V3 marker.
pub fn build_chunk_cuckoo(
    chunks_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    options: &ChunkCuckooOptions,
) -> Result<ChunkCuckooBuildReport, PipelineError> {
    let chunks_path = chunks_path.as_ref();
    let output_path = output_path.as_ref();
    schema::require_sibling_schema_marker(chunks_path)?;
    if output_path.exists() {
        return Err(PipelineError::OutputExists(output_path.to_path_buf()));
    }
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = temp_path(output_path);
    if tmp_path.exists() {
        return Err(PipelineError::OutputExists(tmp_path));
    }

    let result = cuckoo::build_chunks(chunks_path, &tmp_path, options);
    match result {
        Ok(report) => {
            std::fs::rename(&tmp_path, output_path)?;
            Ok(report)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

pub fn build_bucket_merkle(
    index_cuckoo_path: impl AsRef<Path>,
    chunk_cuckoo_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
) -> Result<BucketMerkleBuildReport, PipelineError> {
    build_bucket_merkle_with_options(
        index_cuckoo_path,
        chunk_cuckoo_path,
        out_dir,
        &BucketMerkleOptions::default(),
    )
}

/// The bucket Merkle trees over the DPF/HarmonyPIR INDEX and CHUNK cuckoo
/// tables; both tables must carry a DB V3 header magic.
pub fn build_bucket_merkle_with_options(
    index_cuckoo_path: impl AsRef<Path>,
    chunk_cuckoo_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &BucketMerkleOptions,
) -> Result<BucketMerkleBuildReport, PipelineError> {
    let index_cuckoo_path = index_cuckoo_path.as_ref();
    let chunk_cuckoo_path = chunk_cuckoo_path.as_ref();
    let out_dir = out_dir.as_ref();
    std::fs::create_dir_all(out_dir)?;

    let mut index = bucket_merkle::Input::open(
        index_cuckoo_path,
        INDEX_CUCKOO_MAGIC,
        INDEX_CUCKOO_HEADER_SIZE,
        INDEX_K,
        INDEX_SLOTS_PER_BIN,
        INDEX_PBC_HASHES,
        INDEX_SLOT_SIZE,
    )?;
    let mut chunk = bucket_merkle::Input::open(
        chunk_cuckoo_path,
        CHUNK_CUCKOO_MAGIC,
        CHUNK_CUCKOO_HEADER_SIZE,
        CHUNK_K,
        CHUNK_SLOTS_PER_BIN,
        CHUNK_PBC_HASHES,
        CHUNK_SLOT_SIZE,
    )?;

    let index_sibling_levels = compute_sibling_levels(index.meta.bins_per_table);
    let chunk_sibling_levels = compute_sibling_levels(chunk.meta.bins_per_table);
    let mut output_paths = vec![out_dir.join(MERKLE_BUCKET_ROOT_FILENAME)];
    if !options.root_only {
        output_paths.push(out_dir.join(MERKLE_BUCKET_TREE_TOPS_FILENAME));
        output_paths.push(out_dir.join(MERKLE_BUCKET_ROOTS_FILENAME));
        for level in 0..index_sibling_levels.len() {
            output_paths.push(out_dir.join(merkle_index_sibling_filename(level)));
        }
        for level in 0..chunk_sibling_levels.len() {
            output_paths.push(out_dir.join(merkle_chunk_sibling_filename(level)));
        }
    }
    for path in &output_paths {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
        let tmp = temp_path(path);
        if tmp.exists() {
            return Err(PipelineError::OutputExists(tmp));
        }
    }

    let result = bucket_merkle::build(
        &mut index,
        &mut chunk,
        out_dir,
        &index_sibling_levels,
        &chunk_sibling_levels,
        options,
    );

    match result {
        Ok(report) => {
            for path in output_paths {
                std::fs::rename(temp_path(&path), path)?;
            }
            Ok(report)
        }
        Err(e) => {
            for path in output_paths {
                let _ = std::fs::remove_file(temp_path(&path));
            }
            Err(e)
        }
    }
}

/// What the headers of the DPF/HarmonyPIR INDEX and CHUNK tables of a build
/// say, after checking each against its file length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpfTablesLayout {
    pub index_bins_per_table: u32,
    pub chunk_bins_per_table: u32,
    pub index_master_seed: u64,
    pub index_tag_seed: u64,
    pub chunk_master_seed: u64,
    pub anchor_bytes: Vec<u8>,
}

/// Read the headers of `batch_pir_cuckoo.bin` and `chunk_pir_cuckoo.bin`.
/// Both must be DB V3 tables with the same anchor. The bucket Merkle root is
/// computed from these two files, so a proof of a DB V3 build has to check
/// them, not only the Onion tables.
pub fn inspect_dpf_tables(
    index_cuckoo_path: impl AsRef<Path>,
    chunk_cuckoo_path: impl AsRef<Path>,
) -> Result<DpfTablesLayout, PipelineError> {
    let read = |path: &Path, magic, header_size, k, slots, hashes, slot_size| {
        let mut file = File::open(path)?;
        let mut header = Vec::new();
        (&mut file)
            .take((header_size + DELTA_ANCHOR_BYTES) as u64)
            .read_to_end(&mut header)?;
        let meta = parse_cuckoo_meta(path, &header, magic, header_size, k, slots, hashes)?;
        validate_cuckoo_body(
            path,
            file.metadata()?.len() as usize,
            &meta,
            k,
            slots * slot_size,
        )?;
        header.truncate(meta.header_size);
        Ok::<_, PipelineError>((meta, header))
    };
    let index_cuckoo_path = index_cuckoo_path.as_ref();
    let (index, index_header) = read(
        index_cuckoo_path,
        INDEX_CUCKOO_MAGIC,
        INDEX_CUCKOO_HEADER_SIZE,
        INDEX_K,
        INDEX_SLOTS_PER_BIN,
        INDEX_PBC_HASHES,
        INDEX_SLOT_SIZE,
    )?;
    let chunk_cuckoo_path = chunk_cuckoo_path.as_ref();
    let (chunk, chunk_header) = read(
        chunk_cuckoo_path,
        CHUNK_CUCKOO_MAGIC,
        CHUNK_CUCKOO_HEADER_SIZE,
        CHUNK_K,
        CHUNK_SLOTS_PER_BIN,
        CHUNK_PBC_HASHES,
        CHUNK_SLOT_SIZE,
    )?;
    let anchor_bytes = index_header[INDEX_CUCKOO_HEADER_SIZE..].to_vec();
    if chunk_header[CHUNK_CUCKOO_HEADER_SIZE..] != anchor_bytes {
        return Err(PipelineError::InvalidCuckooHeader {
            path: chunk_cuckoo_path.to_path_buf(),
            reason: "anchor differs from the INDEX table's".into(),
        });
    }
    Ok(DpfTablesLayout {
        index_bins_per_table: index.bins_per_table as u32,
        chunk_bins_per_table: chunk.bins_per_table as u32,
        index_master_seed: u64::from_le_bytes(index_header[24..32].try_into().unwrap()),
        index_tag_seed: u64::from_le_bytes(index_header[32..40].try_into().unwrap()),
        chunk_master_seed: u64::from_le_bytes(chunk_header[24..32].try_into().unwrap()),
        anchor_bytes,
    })
}

fn build_index_cuckoo_table(
    index_data: &[u8],
    entries: &[usize],
    group_id: usize,
    bins_per_table: usize,
    master_seed: u64,
) -> Result<Vec<u32>, PipelineError> {
    let mut table = vec![EMPTY; bins_per_table * INDEX_SLOTS_PER_BIN];
    let keys = [
        derive_cuckoo_key(master_seed, group_id, 0),
        derive_cuckoo_key(master_seed, group_id, 1),
    ];
    for local_index in 0..entries.len() {
        if !cuckoo_insert_index(
            &mut table,
            index_data,
            entries,
            local_index,
            &keys,
            bins_per_table,
        ) {
            return Err(PipelineError::CuckooInsertFailed {
                group_id,
                local_index,
            });
        }
    }
    Ok(table)
}

/// Full-memory reference for the differential test of group spooling.
#[cfg(test)]
fn build_chunk_cuckoo_legacy(
    chunks_path: &Path,
    output_path: &Path,
    options: &ChunkCuckooOptions,
) -> Result<ChunkCuckooBuildReport, PipelineError> {
    let chunks = std::fs::read(chunks_path)?;
    if !(chunks.len() as u64).is_multiple_of(CHUNK_SIZE as u64) {
        return Err(PipelineError::InvalidChunksSize {
            bytes: chunks.len() as u64,
        });
    }
    let n = chunks.len() / CHUNK_SIZE;
    if n > u32::MAX as usize {
        return Err(PipelineError::ChunkIdOverflow(n as u64));
    }

    let mut group_chunks: Vec<Vec<u32>> = vec![Vec::new(); CHUNK_K];
    for chunk_id in 0..n as u32 {
        for group in derive_int_groups_3(chunk_id, CHUNK_K) {
            group_chunks[group].push(chunk_id);
        }
    }

    let max_load = group_chunks.iter().map(Vec::len).max().unwrap_or(0);
    let mut bins_per_table = compute_bins_per_table(max_load, CHUNK_SLOTS_PER_BIN);
    let max_retry_bins = max_retry_bins(bins_per_table);
    let tables = 'retry: loop {
        let mut tables = Vec::with_capacity(CHUNK_K);
        for (group_id, chunk_ids) in group_chunks.iter().enumerate() {
            match build_chunk_cuckoo_table(chunk_ids, group_id, bins_per_table, options.master_seed)
            {
                Ok(table) => tables.push(table),
                Err(PipelineError::CuckooInsertFailed { .. })
                    if bins_per_table < max_retry_bins =>
                {
                    bins_per_table += 1;
                    continue 'retry;
                }
                Err(e) => return Err(e),
            }
        }
        break tables;
    };
    let slots_per_table = bins_per_table * CHUNK_SLOTS_PER_BIN;

    let mut writer = BufWriter::with_capacity(16 * 1024 * 1024, File::create_new(output_path)?);
    write_chunk_cuckoo_header(&mut writer, bins_per_table as u32, options)?;
    for group_id in 0..CHUNK_K {
        let chunk_ids = &group_chunks[group_id];
        let table = &tables[group_id];
        for &local in table {
            if local == EMPTY {
                writer.write_all(&[0u8; CHUNK_SLOT_SIZE])?;
            } else {
                let chunk_id = chunk_ids[local as usize];
                let offset = chunk_id as usize * CHUNK_SIZE;
                writer.write_all(&chunk_id.to_le_bytes())?;
                writer.write_all(&chunks[offset..offset + CHUNK_SIZE])?;
            }
        }
    }
    writer.flush()?;

    let output_bytes = chunk_cuckoo_header_size(options) as u64
        + (CHUNK_K * slots_per_table * CHUNK_SLOT_SIZE) as u64;
    Ok(ChunkCuckooBuildReport {
        chunks: n as u64,
        bins_per_table: bins_per_table as u32,
        slots_per_table: slots_per_table as u64,
        output_bytes,
        total_placements: (n * CHUNK_PBC_HASHES) as u64,
    })
}

fn build_chunk_cuckoo_table(
    chunk_ids: &[u32],
    group_id: usize,
    bins_per_table: usize,
    master_seed: u64,
) -> Result<Vec<u32>, PipelineError> {
    let mut table = vec![EMPTY; bins_per_table * CHUNK_SLOTS_PER_BIN];
    let keys = [
        derive_cuckoo_key(master_seed, group_id, 0),
        derive_cuckoo_key(master_seed, group_id, 1),
    ];
    for local_index in 0..chunk_ids.len() {
        if !cuckoo_insert_chunk(&mut table, chunk_ids, local_index, &keys, bins_per_table) {
            return Err(PipelineError::CuckooInsertFailed {
                group_id,
                local_index,
            });
        }
    }
    Ok(table)
}

fn parse_cuckoo_meta(
    path: &Path,
    data: &[u8],
    expected_magic: u64,
    base_header_size: usize,
    expected_k: usize,
    expected_slots_per_bin: usize,
    expected_num_hashes: usize,
) -> Result<CuckooTableMeta, PipelineError> {
    if data.len() < base_header_size {
        return Err(PipelineError::InvalidCuckooHeader {
            path: path.to_path_buf(),
            reason: format!("file too small for {base_header_size}-byte header"),
        });
    }
    let magic = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let Some(anchor_len) = schema::anchor_len(magic, expected_magic) else {
        let snapshot_magic = expected_magic ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR;
        let delta_magic = expected_magic ^ ANCHOR_MAGIC_V3_DELTA_XOR;
        return Err(PipelineError::SchemaMismatch {
            path: path.to_path_buf(),
            reason: format!(
                "is not a DB V3 table: header magic 0x{magic:016x}, expected snapshot \
                 0x{snapshot_magic:016x} or delta 0x{delta_magic:016x}"
            ),
        });
    };
    let header_size = base_header_size + anchor_len;
    if data.len() < header_size {
        return Err(PipelineError::InvalidCuckooHeader {
            path: path.to_path_buf(),
            reason: format!("truncated anchored header: need {header_size} bytes"),
        });
    }
    let k = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let slots_per_bin = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let bins_per_table = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
    let num_hashes = u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize;
    if k != expected_k {
        return Err(PipelineError::InvalidCuckooHeader {
            path: path.to_path_buf(),
            reason: format!("k={k}, expected {expected_k}"),
        });
    }
    if slots_per_bin != expected_slots_per_bin {
        return Err(PipelineError::InvalidCuckooHeader {
            path: path.to_path_buf(),
            reason: format!("slots_per_bin={slots_per_bin}, expected {expected_slots_per_bin}"),
        });
    }
    if num_hashes != expected_num_hashes {
        return Err(PipelineError::InvalidCuckooHeader {
            path: path.to_path_buf(),
            reason: format!("num_hashes={num_hashes}, expected {expected_num_hashes}"),
        });
    }
    if bins_per_table == 0 {
        return Err(PipelineError::InvalidCuckooHeader {
            path: path.to_path_buf(),
            reason: "bins_per_table must be nonzero".into(),
        });
    }
    Ok(CuckooTableMeta {
        bins_per_table,
        header_size,
    })
}

fn validate_cuckoo_body(
    path: &Path,
    actual_bytes: usize,
    meta: &CuckooTableMeta,
    k: usize,
    bin_size: usize,
) -> Result<(), PipelineError> {
    let expected_bytes = meta.header_size + k * meta.bins_per_table * bin_size;
    if actual_bytes != expected_bytes {
        return Err(PipelineError::InvalidCuckooBody {
            path: path.to_path_buf(),
            expected_bytes: expected_bytes as u64,
            actual_bytes: actual_bytes as u64,
        });
    }
    Ok(())
}

fn compute_sibling_levels(bins_per_table: usize) -> Vec<usize> {
    let mut levels = Vec::new();
    let mut nodes_at_level = bins_per_table;
    loop {
        let num_groups = nodes_at_level.div_ceil(MERKLE_ARITY);
        if num_groups <= MERKLE_TREE_TOP_THRESHOLD {
            break;
        }
        levels.push(num_groups);
        nodes_at_level = num_groups;
    }
    levels
}

fn write_one_tree_top<W: Write>(
    writer: &mut W,
    tree: &PerGroupTree,
    cache_from_level: usize,
) -> Result<(), PipelineError> {
    let num_cached_levels = tree.levels.len().saturating_sub(cache_from_level);
    let total_nodes: usize = tree.levels[cache_from_level..].iter().map(Vec::len).sum();
    writer.write_all(&[cache_from_level as u8])?;
    writer.write_all(&(total_nodes as u32).to_le_bytes())?;
    writer.write_all(&(MERKLE_ARITY as u16).to_le_bytes())?;
    writer.write_all(&[num_cached_levels as u8])?;
    for level in &tree.levels[cache_from_level..] {
        writer.write_all(&(level.len() as u32).to_le_bytes())?;
        for hash in level {
            writer.write_all(hash)?;
        }
    }
    Ok(())
}

fn write_roots(path: &Path, roots: &[Hash256]) -> Result<(), PipelineError> {
    let mut writer = BufWriter::new(File::create_new(path)?);
    for root in roots {
        writer.write_all(root)?;
    }
    writer.flush()?;
    Ok(())
}

fn bucket_sib_magic(table_type: u8, level: u8) -> u64 {
    0xBA7C_B000_0000_0000u64 | ((table_type as u64) << 40) | ((level as u64) << 16)
}

fn merkle_index_sibling_filename(level: usize) -> String {
    format!("merkle_bucket_index_sib_L{level}.bin")
}

fn merkle_chunk_sibling_filename(level: usize) -> String {
    format!("merkle_bucket_chunk_sib_L{level}.bin")
}

fn compute_bin_leaf_hash(bin_index: u32, bin_content: &[u8]) -> Hash256 {
    let mut preimage = Vec::with_capacity(4 + bin_content.len());
    preimage.extend_from_slice(&bin_index.to_le_bytes());
    preimage.extend_from_slice(bin_content);
    sha256(&preimage)
}

fn compute_parent_n(children: &[Hash256]) -> Hash256 {
    let mut preimage = Vec::with_capacity(children.len() * MERKLE_HASH_SIZE);
    for child in children {
        preimage.extend_from_slice(child);
    }
    sha256(&preimage)
}

fn sha256(data: &[u8]) -> Hash256 {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn build_utxo_chunks_inner<const K: usize, const R: usize>(
    flat_utxo_path: &Path,
    options: &UtxoChunkBuildOptions,
    chunks_path: &Path,
    index_path: &Path,
    top_path: &Path,
    whales_path: &Path,
) -> Result<UtxoChunkBuildReport, PipelineError> {
    let bytes = std::fs::metadata(flat_utxo_path)?.len();
    if bytes % flat_entry_size::<K>() as u64 != 0 {
        return Err(flat_size_error::<K>(bytes));
    }
    let input_entries = bytes / flat_entry_size::<K>() as u64;

    let mut chunks_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(chunks_path)?);
    let mut index_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(index_path)?);

    let mut current_offset = 0u64;
    let mut report = UtxoChunkBuildReport {
        input_entries,
        dust_utxos_skipped: 0,
        whale_spks_excluded: 0,
        groups_written: 0,
        index_entries: 0,
        chunks_written: 0,
        chunks_file_bytes: 0,
        index_file_bytes: 0,
        data_bytes: 0,
        padding_bytes: 0,
    };
    let mut whale_entries: Vec<([u8; K], usize)> = Vec::new();
    let mut top_heap: BinaryHeap<Reverse<TopEntry<K>>> = BinaryHeap::new();

    let dust_skipped = grouping::visit_keyed::<K, R>(
        flat_utxo_path,
        chunks_path,
        options,
        |script_hash: [u8; K], count, mut entries| {
            if count > options.max_utxos_per_spk {
                write_index_entry(&mut index_writer, &script_hash, 0, 0)?;
                whale_entries.push((script_hash, count));
                report.whale_spks_excluded += 1;
                report.index_entries += 1;
                return Ok(());
            }

            entries.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.height));
            let first_txid = entries[0].txid;
            let first_vout = entries[0].vout;
            let data = serialize_group_sorted(&entries);
            let data_len = data.len();
            push_top_entry(
                &mut top_heap,
                (data_len, script_hash, first_txid, first_vout),
            );

            let num_chunks = data_len.div_ceil(CHUNK_SIZE);
            if num_chunks > u8::MAX as usize {
                return Err(PipelineError::ChunkCountOverflow {
                    script_hash: script_hash.to_vec(),
                    chunks: num_chunks,
                });
            }
            let padded_len = num_chunks * CHUNK_SIZE;
            let padding = padded_len - data_len;
            let start_chunk_id = current_offset / CHUNK_SIZE as u64;
            if start_chunk_id > u32::MAX as u64 {
                return Err(PipelineError::ChunkIdOverflow(start_chunk_id));
            }

            write_index_entry(
                &mut index_writer,
                &script_hash,
                start_chunk_id as u32,
                num_chunks as u8,
            )?;
            chunks_writer.write_all(&data)?;
            if padding > 0 {
                chunks_writer.write_all(&ZERO_PAD[..padding])?;
            }

            current_offset += padded_len as u64;
            report.groups_written += 1;
            report.index_entries += 1;
            report.chunks_written += num_chunks as u64;
            report.data_bytes += data_len as u64;
            report.padding_bytes += padding as u64;
            Ok(())
        },
    )?;
    report.dust_utxos_skipped = dust_skipped;

    chunks_writer.flush()?;
    index_writer.flush()?;
    report.chunks_file_bytes = current_offset;
    report.index_file_bytes = report.index_entries * (K + 4 + 1) as u64;

    write_top100(top_path, top_heap)?;
    write_whales(whales_path, &mut whale_entries, options.max_utxos_per_spk)?;

    Ok(report)
}

fn build_onion_pack_inner<const K: usize, const R: usize>(
    flat_utxo_path: &Path,
    options: &OnionPackOptions,
    payload_size: usize,
    packed_path: &Path,
    index_path: &Path,
) -> Result<OnionPackReport, PipelineError> {
    let bytes = std::fs::metadata(flat_utxo_path)?.len();
    if bytes % flat_entry_size::<K>() as u64 != 0 {
        return Err(flat_size_error::<K>(bytes));
    }
    let input_entries = bytes / flat_entry_size::<K>() as u64;

    let packed_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(packed_path)?);
    let mut packer = OnionPacker::new(packed_writer, options.entry_size, payload_size);
    let mut index_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(index_path)?);

    let mut report = OnionPackReport {
        input_entries,
        dust_utxos_skipped: 0,
        whale_spks_excluded: 0,
        groups_packed: 0,
        onion_entries: 0,
        packed_file_bytes: 0,
        index_file_bytes: 0,
        data_bytes: 0,
        padding_bytes: 0,
        max_serialized_len: 0,
    };

    let group_options = UtxoChunkBuildOptions {
        partitions: options.partitions,
        dust_threshold_sats: options.dust_threshold_sats,
        max_utxos_per_spk: options.max_utxos_per_spk,
    };
    let dust_skipped = grouping::visit_keyed::<K, R>(
        flat_utxo_path,
        packed_path,
        &group_options,
        |script_hash: [u8; K], count, mut entries| {
            if count > options.max_utxos_per_spk {
                write_onion_index_entry(&mut index_writer, &script_hash, 0, 0, ONION_WHALE_FLAG)?;
                report.whale_spks_excluded += 1;
                return Ok(());
            }

            entries.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.height));
            let data = serialize_group_sorted(&entries);
            report.max_serialized_len = report.max_serialized_len.max(data.len());
            let (entry_id, byte_offset, num_entries) = packer.pack(&script_hash, &data)?;
            write_onion_index_entry(
                &mut index_writer,
                &script_hash,
                entry_id,
                byte_offset,
                num_entries,
            )?;
            report.groups_packed += 1;
            Ok(())
        },
    )?;
    report.dust_utxos_skipped = dust_skipped;

    packer.finish()?;
    index_writer.flush()?;

    report.onion_entries = packer.entry_count;
    report.packed_file_bytes = packer.entry_count * options.entry_size as u64;
    report.index_file_bytes =
        (report.groups_packed + report.whale_spks_excluded) * (K + 4 + 2 + 1) as u64;
    report.data_bytes = packer.total_data;
    report.padding_bytes = packer.total_padding;

    Ok(report)
}

fn build_delta_chunks_inner(
    grouped_delta_path: &Path,
    chunks_path: &Path,
    index_path: &Path,
) -> Result<DeltaChunkBuildReport, PipelineError> {
    let data = std::fs::read(grouped_delta_path)?;
    let mut chunks_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(chunks_path)?);
    let mut index_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(index_path)?);
    let mut pos = 0usize;
    let num_scripts = read_delta_u32(&data, &mut pos, grouped_delta_path)? as usize;
    let mut next_chunk_id = 0u64;
    let mut report = DeltaChunkBuildReport {
        scripts: num_scripts as u64,
        chunks_written: 0,
        index_entries: 0,
        skipped_too_large: 0,
        chunks_file_bytes: 0,
        index_file_bytes: 0,
        data_bytes: 0,
        padding_bytes: 0,
    };

    for _ in 0..num_scripts {
        let (script_hash, delta_bytes) =
            read_delta_group_body(&data, &mut pos, grouped_delta_path)?;
        let num_chunks = delta_bytes.len().div_ceil(CHUNK_SIZE);
        report.index_entries += 1;

        if num_chunks > u8::MAX as usize {
            write_index_entry(&mut index_writer, script_hash, 0, 0)?;
            report.skipped_too_large += 1;
            continue;
        }
        if next_chunk_id > u32::MAX as u64 {
            return Err(PipelineError::ChunkIdOverflow(next_chunk_id));
        }

        chunks_writer.write_all(delta_bytes)?;
        let padding = num_chunks * CHUNK_SIZE - delta_bytes.len();
        if padding > 0 {
            chunks_writer.write_all(&ZERO_PAD[..padding])?;
        }
        write_index_entry(
            &mut index_writer,
            script_hash,
            next_chunk_id as u32,
            num_chunks as u8,
        )?;

        next_chunk_id += num_chunks as u64;
        report.chunks_written += num_chunks as u64;
        report.data_bytes += delta_bytes.len() as u64;
        report.padding_bytes += padding as u64;
    }
    if pos != data.len() {
        return Err(PipelineError::InvalidDeltaFormat {
            path: grouped_delta_path.to_path_buf(),
            reason: format!("{} trailing bytes after grouped delta", data.len() - pos),
        });
    }
    chunks_writer.flush()?;
    index_writer.flush()?;
    report.chunks_file_bytes = next_chunk_id * CHUNK_SIZE as u64;
    report.index_file_bytes = report.index_entries * INDEX_RECORD_SIZE_V3 as u64;
    Ok(report)
}

fn build_delta_onion_pack_inner(
    grouped_delta_path: &Path,
    packed_path: &Path,
    index_path: &Path,
    options: &OnionPackOptions,
    payload_size: usize,
) -> Result<DeltaOnionPackReport, PipelineError> {
    let data = std::fs::read(grouped_delta_path)?;
    let packed_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(packed_path)?);
    let mut packer = OnionPacker::new(packed_writer, options.entry_size, payload_size);
    let mut index_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(index_path)?);
    let mut pos = 0usize;
    let num_scripts = read_delta_u32(&data, &mut pos, grouped_delta_path)? as usize;
    let mut report = DeltaOnionPackReport {
        scripts: num_scripts as u64,
        groups_packed: 0,
        whale_spks_excluded: 0,
        onion_entries: 0,
        packed_file_bytes: 0,
        index_file_bytes: 0,
        data_bytes: 0,
        padding_bytes: 0,
        max_serialized_len: 0,
    };

    for _ in 0..num_scripts {
        let (script_hash, delta_bytes) =
            read_delta_group_body(&data, &mut pos, grouped_delta_path)?;
        report.max_serialized_len = report.max_serialized_len.max(delta_bytes.len());
        if delta_bytes.len().div_ceil(payload_size) > u8::MAX as usize {
            write_onion_index_entry(&mut index_writer, script_hash, 0, 0, ONION_WHALE_FLAG)?;
            report.whale_spks_excluded += 1;
            continue;
        }

        let (entry_id, byte_offset, num_entries) = packer.pack(script_hash, delta_bytes)?;
        write_onion_index_entry(
            &mut index_writer,
            script_hash,
            entry_id,
            byte_offset,
            num_entries,
        )?;
        report.groups_packed += 1;
    }
    if pos != data.len() {
        return Err(PipelineError::InvalidDeltaFormat {
            path: grouped_delta_path.to_path_buf(),
            reason: format!("{} trailing bytes after grouped delta", data.len() - pos),
        });
    }

    packer.finish()?;
    index_writer.flush()?;
    report.onion_entries = packer.entry_count;
    report.packed_file_bytes = packer.entry_count * options.entry_size as u64;
    report.index_file_bytes =
        (report.groups_packed + report.whale_spks_excluded) * ONION_INDEX_RECORD_SIZE_V3 as u64;
    report.data_bytes = packer.total_data;
    report.padding_bytes = packer.total_padding;
    Ok(report)
}

fn build_onion_data_cuckoo_inner(
    packed_path: &Path,
    options: &OnionDataCuckooOptions,
    cuckoo_path: &Path,
) -> Result<OnionDataCuckooBuildReport, PipelineError> {
    let bytes = std::fs::metadata(packed_path)?.len();
    if bytes % options.entry_size as u64 != 0 {
        return Err(PipelineError::InvalidOnionPackedSize {
            bytes,
            entry_size: options.entry_size,
        });
    }
    let packed_entries = bytes / options.entry_size as u64;
    if packed_entries > u32::MAX as u64 {
        return Err(PipelineError::OnionEntryIdOverflow(packed_entries));
    }

    let mut groups: Vec<Vec<u32>> = (0..CHUNK_K).map(|_| Vec::new()).collect();
    for entry_id in 0..packed_entries as u32 {
        for group in derive_int_groups_3(entry_id, CHUNK_K) {
            groups[group].push(entry_id);
        }
    }

    let max_group = groups.iter().map(Vec::len).max().unwrap_or(0);
    let mut bins_per_table = ((max_group as f64 / CUCKOO_LOAD_FACTOR).ceil() as usize).max(1);
    let max_retry_bins = max_retry_bins(bins_per_table);
    let tables = 'retry: loop {
        let mut tables = Vec::with_capacity(CHUNK_K);
        for (group_id, entries) in groups.iter().enumerate() {
            let mut sorted = entries.clone();
            sorted.sort_unstable();
            let mut keys = [0u64; ONION_DATA_CUCKOO_HASHES];
            for (h, key) in keys.iter_mut().enumerate() {
                *key = derive_cuckoo_key(options.master_seed, group_id, h);
            }
            match build_onion_data_cuckoo_table(&sorted, &keys, bins_per_table) {
                Some(table) => tables.push(table),
                None if bins_per_table < max_retry_bins => {
                    bins_per_table += 1;
                    continue 'retry;
                }
                None => {
                    return Err(PipelineError::CuckooInsertFailed {
                        group_id,
                        local_index: sorted.len(),
                    });
                }
            }
        }
        break tables;
    };

    let bins_per_table_u32 = bins_per_table as u32;
    write_onion_data_cuckoo_file(
        cuckoo_path,
        &tables,
        bins_per_table_u32,
        packed_entries,
        options,
    )?;

    let header_size = ONION_DATA_CUCKOO_HEADER_SIZE
        + header_anchor(options.snapshot_anchor, options.delta_anchor).map_or(0, |a| a.len());
    Ok(OnionDataCuckooBuildReport {
        packed_entries,
        bins_per_table: bins_per_table_u32,
        output_bytes: header_size as u64 + CHUNK_K as u64 * bins_per_table as u64 * 4,
        total_placements: packed_entries * CHUNK_PBC_HASHES as u64,
    })
}

fn build_onion_index_cuckoo_inner(
    index_path: &Path,
    options: &OnionIndexCuckooOptions,
    bins_path: &Path,
    meta_path: &Path,
) -> Result<OnionIndexCuckooBuildReport, PipelineError> {
    let record_size = ONION_INDEX_RECORD_SIZE_V3;
    let script_hash_size = SCRIPT_HASH_SIZE_V3;
    let index_data = std::fs::read(index_path)?;
    if !(index_data.len() as u64).is_multiple_of(record_size as u64) {
        return Err(PipelineError::InvalidRecordFileSize {
            what: "Onion INDEX record",
            bytes: index_data.len() as u64,
            record_size,
        });
    }
    let index_entries = index_data.len() / record_size;
    if index_entries > u32::MAX as usize {
        return Err(PipelineError::OnionEntryIdOverflow(index_entries as u64));
    }
    let slots_per_bin = onion_index_slots_per_bin(schema::onion_payload_size(options.entry_size)?)?;
    // Fail before any table work if the header magic cannot be formed.
    schema::magic(
        ONION_INDEX_META_MAGIC,
        header_anchor(options.snapshot_anchor, options.delta_anchor).as_ref(),
    )?;

    let mut non_whale_entries = 0u64;
    let mut groups: Vec<Vec<u32>> = (0..INDEX_K).map(|_| Vec::new()).collect();
    for i in 0..index_entries {
        let base = i * record_size;
        let script_hash = &index_data[base..base + script_hash_size];
        if index_data[base + record_size - 1] != ONION_WHALE_FLAG {
            non_whale_entries += 1;
        }
        for group in derive_groups_3_v3(script_hash, INDEX_K) {
            groups[group].push(i as u32);
        }
    }

    // One keyed SHA-256 per record, shared by the tag check and the three
    // slots the record is written to.
    let tags: Vec<u64> = index_data
        .chunks_exact(record_size)
        .map(|record| {
            u64::from_le_bytes(compute_tag_v3(
                options.tag_seed,
                &record[..script_hash_size],
            ))
        })
        .collect();
    let mut group_tags = Vec::new();
    for (group_id, entries) in groups.iter().enumerate() {
        group_tags.clear();
        group_tags.extend(entries.iter().map(|&i| tags[i as usize]));
        schema::check_group_tags("OnionPIR INDEX", group_id, &mut group_tags)?;
    }

    let max_group = groups.iter().map(Vec::len).max().unwrap_or(0);
    let mut bins_per_table = compute_bins_per_table(max_group, slots_per_bin).max(1);
    let max_retry_bins = max_retry_bins(bins_per_table);
    let tables = 'retry: loop {
        let mut tables = Vec::with_capacity(INDEX_K);
        for (group_id, entries) in groups.iter().enumerate() {
            let mut sorted = entries.clone();
            sorted.sort_unstable();
            match build_onion_index_cuckoo_table(
                group_id,
                &sorted,
                &index_data,
                bins_per_table,
                slots_per_bin,
                options.master_seed,
            ) {
                Some(table) => tables.push(table),
                None if bins_per_table < max_retry_bins => {
                    bins_per_table += 1;
                    continue 'retry;
                }
                None => {
                    return Err(PipelineError::CuckooInsertFailed {
                        group_id,
                        local_index: sorted.len(),
                    });
                }
            }
        }
        break tables;
    };

    write_onion_index_bins(
        bins_path,
        &tables,
        &index_data,
        &tags,
        bins_per_table,
        slots_per_bin,
        options,
    )?;
    write_onion_index_meta(meta_path, bins_per_table as u32, slots_per_bin, options)?;

    let raw_bins_file_bytes = INDEX_K as u64 * bins_per_table as u64 * options.entry_size as u64;
    let meta_file_bytes = ONION_INDEX_META_HEADER_SIZE as u64
        + header_anchor(options.snapshot_anchor, options.delta_anchor).map_or(0, |a| a.len())
            as u64;

    Ok(OnionIndexCuckooBuildReport {
        index_entries: index_entries as u64,
        non_whale_entries,
        bins_per_table: bins_per_table as u32,
        slots_per_bin: slots_per_bin as u16,
        raw_bins_file_bytes,
        meta_file_bytes,
        total_placements: index_entries as u64 * INDEX_PBC_HASHES as u64,
    })
}

fn temp_path(path: &Path) -> PathBuf {
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("out");
    path.with_file_name(format!("{file_name}.tmp-{}", std::process::id()))
}

fn write_index_cuckoo_header<W: Write>(
    writer: &mut W,
    bins_per_table: u32,
    options: &IndexCuckooOptions,
) -> Result<(), PipelineError> {
    let anchor = header_anchor(options.snapshot_anchor, options.delta_anchor);
    let magic = schema::magic(INDEX_CUCKOO_MAGIC, anchor.as_ref())?;
    writer.write_all(&magic.to_le_bytes())?;
    writer.write_all(&(INDEX_K as u32).to_le_bytes())?;
    writer.write_all(&(INDEX_SLOTS_PER_BIN as u32).to_le_bytes())?;
    writer.write_all(&bins_per_table.to_le_bytes())?;
    writer.write_all(&(INDEX_PBC_HASHES as u32).to_le_bytes())?;
    writer.write_all(&options.master_seed.to_le_bytes())?;
    writer.write_all(&options.tag_seed.to_le_bytes())?;
    if let Some(anchor) = anchor {
        anchor.write_to(writer)?;
    }
    Ok(())
}

fn write_chunk_cuckoo_header<W: Write>(
    writer: &mut W,
    bins_per_table: u32,
    options: &ChunkCuckooOptions,
) -> Result<(), PipelineError> {
    let anchor = header_anchor(options.snapshot_anchor, options.delta_anchor);
    let magic = schema::magic(CHUNK_CUCKOO_MAGIC, anchor.as_ref())?;
    writer.write_all(&magic.to_le_bytes())?;
    writer.write_all(&(CHUNK_K as u32).to_le_bytes())?;
    writer.write_all(&(CHUNK_SLOTS_PER_BIN as u32).to_le_bytes())?;
    writer.write_all(&bins_per_table.to_le_bytes())?;
    writer.write_all(&(CHUNK_PBC_HASHES as u32).to_le_bytes())?;
    writer.write_all(&options.master_seed.to_le_bytes())?;
    if let Some(anchor) = anchor {
        anchor.write_to(writer)?;
    }
    Ok(())
}

fn index_cuckoo_header_size(options: &IndexCuckooOptions) -> usize {
    INDEX_CUCKOO_HEADER_SIZE
        + header_anchor(options.snapshot_anchor, options.delta_anchor).map_or(0, |a| a.len())
}

fn chunk_cuckoo_header_size(options: &ChunkCuckooOptions) -> usize {
    CHUNK_CUCKOO_HEADER_SIZE
        + header_anchor(options.snapshot_anchor, options.delta_anchor).map_or(0, |a| a.len())
}

fn header_anchor(
    snapshot_anchor: Option<[u8; CHAIN_ANCHOR_BYTES]>,
    delta_anchor: Option<[u8; DELTA_ANCHOR_BYTES]>,
) -> Option<HeaderAnchorBytes> {
    match (snapshot_anchor, delta_anchor) {
        (Some(_), Some(_)) => {
            panic!("snapshot_anchor and delta_anchor are mutually exclusive")
        }
        (Some(anchor), None) => Some(HeaderAnchorBytes::Snapshot(anchor)),
        (None, Some(anchor)) => Some(HeaderAnchorBytes::Delta(anchor)),
        (None, None) => None,
    }
}

fn write_index_entry<W: Write>(
    writer: &mut W,
    script_hash: &[u8],
    start_chunk_id: u32,
    num_chunks: u8,
) -> Result<(), PipelineError> {
    writer.write_all(script_hash)?;
    writer.write_all(&start_chunk_id.to_le_bytes())?;
    writer.write_all(&[num_chunks])?;
    Ok(())
}

fn validate_onion_entry_size(entry_size: usize) -> Result<(), PipelineError> {
    if entry_size == 0 || entry_size > u16::MAX as usize {
        return Err(PipelineError::InvalidOnionEntrySize(entry_size));
    }
    Ok(())
}

fn onion_index_slots_per_bin(entry_size: usize) -> Result<usize, PipelineError> {
    let slots_per_bin = entry_size / ONION_INDEX_SLOT_SIZE;
    if slots_per_bin == 0 || slots_per_bin > u16::MAX as usize {
        return Err(PipelineError::InvalidOnionIndexEntrySize {
            entry_size,
            slot_size: ONION_INDEX_SLOT_SIZE,
        });
    }
    Ok(slots_per_bin)
}

fn build_merkle_group_tree(leaf_hashes: Vec<Hash256>, arity: usize) -> PerGroupTree {
    let mut levels = vec![leaf_hashes];
    loop {
        let prev = levels.last().unwrap();
        if prev.len() <= 1 {
            break;
        }
        let mut next = Vec::with_capacity(prev.len().div_ceil(arity));
        for i in 0..prev.len().div_ceil(arity) {
            let start = i * arity;
            let end = (start + arity).min(prev.len());
            let mut children = prev[start..end].to_vec();
            children.resize(arity, ZERO_HASH);
            next.push(compute_parent_n(&children));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    PerGroupTree { levels, root }
}

fn write_onion_index_entry<W: Write>(
    writer: &mut W,
    script_hash: &[u8],
    entry_id: u32,
    byte_offset: u16,
    num_entries: u8,
) -> Result<(), PipelineError> {
    writer.write_all(script_hash)?;
    writer.write_all(&entry_id.to_le_bytes())?;
    writer.write_all(&byte_offset.to_le_bytes())?;
    writer.write_all(&[num_entries])?;
    Ok(())
}

struct OnionPacker<W: Write> {
    writer: W,
    current_entry: Vec<u8>,
    current_pos: usize,
    entry_count: u64,
    total_padding: u64,
    total_data: u64,
    /// Bytes of one packed entry that hold UTXO data: the entry's last 256
    /// bytes stay zero here for its Merkle path.
    entry_size: usize,
}

impl<W: Write> OnionPacker<W> {
    /// `record_size` is the size of an entry on disk (one OnionPIR
    /// plaintext), `payload_size` the part of it that data is packed into.
    fn new(writer: W, record_size: usize, payload_size: usize) -> Self {
        debug_assert!(payload_size > 0 && payload_size <= record_size);
        Self {
            writer,
            current_entry: vec![0u8; record_size],
            current_pos: 0,
            entry_count: 0,
            total_padding: 0,
            total_data: 0,
            entry_size: payload_size,
        }
    }

    fn pack(&mut self, script_hash: &[u8], data: &[u8]) -> Result<(u32, u16, u8), PipelineError> {
        let data_len = data.len();
        self.total_data += data_len as u64;

        if data_len == 0 {
            return Ok((self.current_entry_id()?, self.current_pos as u16, 1));
        }

        let remaining = self.entry_size - self.current_pos;
        if data_len <= remaining {
            let entry_id = self.current_entry_id()?;
            let offset = self.current_pos;
            self.current_entry[self.current_pos..self.current_pos + data_len].copy_from_slice(data);
            self.current_pos += data_len;
            if self.current_pos == self.entry_size {
                self.write_full_current_entry()?;
            }
            return Ok((entry_id, offset as u16, 1));
        }

        self.flush_partial_entry()?;
        let entry_id_u64 = self.entry_count;
        let entry_id = self.current_entry_id()?;

        if data_len <= self.entry_size {
            self.current_entry[..data_len].copy_from_slice(data);
            self.current_pos = data_len;
            if self.current_pos == self.entry_size {
                self.write_full_current_entry()?;
            }
            return Ok((entry_id, 0, 1));
        }

        let num_entries = data_len.div_ceil(self.entry_size);
        if num_entries > u8::MAX as usize {
            return Err(PipelineError::OnionSpanOverflow {
                script_hash: script_hash.to_vec(),
                bytes: data_len,
                entries: num_entries,
            });
        }
        if entry_id_u64 + num_entries as u64 - 1 > u32::MAX as u64 {
            return Err(PipelineError::OnionEntryIdOverflow(
                entry_id_u64 + num_entries as u64 - 1,
            ));
        }

        let mut written = 0;
        for i in 0..num_entries {
            let chunk_len = (data_len - written).min(self.entry_size);
            self.current_entry[..chunk_len].copy_from_slice(&data[written..written + chunk_len]);
            written += chunk_len;

            if i < num_entries - 1 {
                self.write_full_current_entry()?;
            } else {
                self.current_pos = chunk_len;
                if self.current_pos == self.entry_size {
                    self.write_full_current_entry()?;
                }
            }
        }

        Ok((entry_id, 0, num_entries as u8))
    }

    fn finish(&mut self) -> Result<(), PipelineError> {
        self.flush_partial_entry()?;
        self.writer.flush()?;
        Ok(())
    }

    fn current_entry_id(&self) -> Result<u32, PipelineError> {
        if self.entry_count > u32::MAX as u64 {
            return Err(PipelineError::OnionEntryIdOverflow(self.entry_count));
        }
        Ok(self.entry_count as u32)
    }

    fn flush_partial_entry(&mut self) -> Result<(), PipelineError> {
        if self.current_pos > 0 {
            self.writer.write_all(&self.current_entry)?;
            self.total_padding += (self.entry_size - self.current_pos) as u64;
            self.entry_count += 1;
            self.current_entry.fill(0);
            self.current_pos = 0;
        }
        Ok(())
    }

    fn write_full_current_entry(&mut self) -> Result<(), PipelineError> {
        self.writer.write_all(&self.current_entry)?;
        self.entry_count += 1;
        self.current_entry.fill(0);
        self.current_pos = 0;
        Ok(())
    }
}

fn build_onion_index_cuckoo_table(
    group_id: usize,
    entries: &[u32],
    index_data: &[u8],
    bins_per_table: usize,
    slots_per_bin: usize,
    master_seed: u64,
) -> Option<Vec<u32>> {
    let total_slots = bins_per_table * slots_per_bin;
    let mut table = vec![EMPTY; total_slots];
    let mut bin_occupancy = vec![0usize; bins_per_table];
    let key0 = derive_cuckoo_key(master_seed, group_id, 0);
    let key1 = derive_cuckoo_key(master_seed, group_id, 1);

    for &idx in entries {
        let script_hash = onion_index_script_hash(index_data, idx);
        let bin0 = cuckoo_hash_v3(script_hash, key0, bins_per_table);
        let bin1 = cuckoo_hash_v3(script_hash, key1, bins_per_table);
        let (first, second) = if bin_occupancy[bin0] <= bin_occupancy[bin1] {
            (bin0, bin1)
        } else {
            (bin1, bin0)
        };

        if place_onion_index_slot(&mut table, &mut bin_occupancy, slots_per_bin, first, idx)
            || place_onion_index_slot(&mut table, &mut bin_occupancy, slots_per_bin, second, idx)
        {
            continue;
        }

        let mut current_idx = idx;
        let mut current_bin = first;
        let mut success = false;
        for kick in 0..CUCKOO_MAX_KICKS {
            let occ = bin_occupancy[current_bin];
            let evict_slot = kick % occ;
            let slot_index = current_bin * slots_per_bin + evict_slot;
            let evicted = table[slot_index];
            table[slot_index] = current_idx;

            let ev_script_hash = onion_index_script_hash(index_data, evicted);
            let ev_bin0 = cuckoo_hash_v3(ev_script_hash, key0, bins_per_table);
            let ev_bin1 = cuckoo_hash_v3(ev_script_hash, key1, bins_per_table);
            let alt_bin = if ev_bin0 == current_bin {
                ev_bin1
            } else {
                ev_bin0
            };

            if place_onion_index_slot(
                &mut table,
                &mut bin_occupancy,
                slots_per_bin,
                alt_bin,
                evicted,
            ) {
                success = true;
                break;
            }

            current_idx = evicted;
            current_bin = alt_bin;
        }

        if !success {
            return None;
        }
    }

    Some(table)
}

fn place_onion_index_slot(
    table: &mut [u32],
    bin_occupancy: &mut [usize],
    slots_per_bin: usize,
    bin: usize,
    idx: u32,
) -> bool {
    let occ = bin_occupancy[bin];
    if occ >= slots_per_bin {
        return false;
    }
    table[bin * slots_per_bin + occ] = idx;
    bin_occupancy[bin] += 1;
    true
}

fn onion_index_script_hash(index_data: &[u8], idx: u32) -> &[u8] {
    let base = idx as usize * ONION_INDEX_RECORD_SIZE_V3;
    &index_data[base..base + SCRIPT_HASH_SIZE_V3]
}

/// Write every bin as `options.entry_size` bytes, group after group. A bin
/// has its slots in the payload and its last 256 bytes zero until
/// [`build_onion_merkle_v3`] writes the path there; its leaf binds the bin's
/// position and is computed then. `tags` are the fingerprint tags by record.
fn write_onion_index_bins(
    bins_path: &Path,
    tables: &[Vec<u32>],
    index_data: &[u8],
    tags: &[u64],
    bins_per_table: usize,
    slots_per_bin: usize,
    options: &OnionIndexCuckooOptions,
) -> Result<(), PipelineError> {
    let mut bins_writer = BufWriter::with_capacity(1024 * 1024, File::create_new(bins_path)?);
    let mut bin = vec![0u8; options.entry_size];
    for table in tables {
        for bin_index in 0..bins_per_table {
            serialize_onion_index_bin(&mut bin, table, bin_index, index_data, tags, slots_per_bin);
            bins_writer.write_all(&bin)?;
        }
    }
    bins_writer.flush()?;
    Ok(())
}

fn serialize_onion_index_bin(
    out: &mut [u8],
    table: &[u32],
    bin: usize,
    index_data: &[u8],
    tags: &[u64],
    slots_per_bin: usize,
) {
    let record_size = ONION_INDEX_RECORD_SIZE_V3;
    let script_hash_size = SCRIPT_HASH_SIZE_V3;
    out.fill(0);
    let base = bin * slots_per_bin;
    for slot in 0..slots_per_bin {
        let idx = table[base + slot];
        if idx == EMPTY {
            continue;
        }

        let record_base = idx as usize * record_size;
        let tag = tags[idx as usize].to_le_bytes();
        let slot_offset = slot * ONION_INDEX_SLOT_SIZE;
        out[slot_offset..slot_offset + 8].copy_from_slice(&tag);
        out[slot_offset + 8..slot_offset + ONION_INDEX_SLOT_SIZE].copy_from_slice(
            &index_data[record_base + script_hash_size..record_base + record_size],
        );
    }
}

fn write_onion_index_meta(
    path: &Path,
    bins_per_table: u32,
    slots_per_bin: usize,
    options: &OnionIndexCuckooOptions,
) -> Result<(), PipelineError> {
    let anchor = header_anchor(options.snapshot_anchor, options.delta_anchor);
    let magic = schema::magic(ONION_INDEX_META_MAGIC, anchor.as_ref())?;
    let mut writer = BufWriter::new(File::create_new(path)?);
    writer.write_all(&magic.to_le_bytes())?;
    writer.write_all(&(INDEX_K as u32).to_le_bytes())?;
    writer.write_all(&(ONION_INDEX_CUCKOO_HASHES as u32).to_le_bytes())?;
    writer.write_all(&(slots_per_bin as u32).to_le_bytes())?;
    writer.write_all(&bins_per_table.to_le_bytes())?;
    writer.write_all(&options.master_seed.to_le_bytes())?;
    writer.write_all(&options.tag_seed.to_le_bytes())?;
    writer.write_all(&(ONION_INDEX_SLOT_SIZE as u32).to_le_bytes())?;
    if let Some(anchor) = anchor {
        anchor.write_to(&mut writer)?;
    }
    writer.flush()?;
    Ok(())
}

fn build_onion_data_cuckoo_table(
    entries: &[u32],
    keys: &[u64; ONION_DATA_CUCKOO_HASHES],
    bins_per_table: usize,
) -> Option<Vec<u32>> {
    let mut table = vec![EMPTY; bins_per_table];

    for &entry_id in entries {
        let mut placed = false;
        for &key in keys {
            let bin = cuckoo_hash_int(entry_id, key, bins_per_table);
            if table[bin] == EMPTY {
                table[bin] = entry_id;
                placed = true;
                break;
            }
        }
        if placed {
            continue;
        }

        let mut current_id = entry_id;
        let mut current_hash_fn = 0;
        let mut current_bin = cuckoo_hash_int(entry_id, keys[0], bins_per_table);
        let mut success = false;

        for kick in 0..CUCKOO_MAX_KICKS {
            let evicted = table[current_bin];
            table[current_bin] = current_id;

            let mut found_empty = false;
            for h in 0..ONION_DATA_CUCKOO_HASHES {
                let try_h = (current_hash_fn + 1 + h) % ONION_DATA_CUCKOO_HASHES;
                let bin = cuckoo_hash_int(evicted, keys[try_h], bins_per_table);
                if bin == current_bin {
                    continue;
                }
                if table[bin] == EMPTY {
                    table[bin] = evicted;
                    found_empty = true;
                    success = true;
                    break;
                }
            }
            if found_empty {
                break;
            }

            let alt_h = (current_hash_fn + 1 + kick % (ONION_DATA_CUCKOO_HASHES - 1))
                % ONION_DATA_CUCKOO_HASHES;
            let alt_bin = cuckoo_hash_int(evicted, keys[alt_h], bins_per_table);
            let final_bin = if alt_bin == current_bin {
                cuckoo_hash_int(
                    evicted,
                    keys[(alt_h + 1) % ONION_DATA_CUCKOO_HASHES],
                    bins_per_table,
                )
            } else {
                alt_bin
            };

            current_id = evicted;
            current_hash_fn = alt_h;
            current_bin = final_bin;
        }

        if !success {
            return None;
        }
    }

    Some(table)
}

fn write_onion_data_cuckoo_file(
    path: &Path,
    tables: &[Vec<u32>],
    bins_per_table: u32,
    packed_entries: u64,
    options: &OnionDataCuckooOptions,
) -> Result<(), PipelineError> {
    let anchor = header_anchor(options.snapshot_anchor, options.delta_anchor);
    let magic = schema::magic(ONION_DATA_CUCKOO_MAGIC, anchor.as_ref())?;
    let mut writer = BufWriter::with_capacity(1024 * 1024, File::create_new(path)?);
    writer.write_all(&magic.to_le_bytes())?;
    writer.write_all(&(CHUNK_K as u32).to_le_bytes())?;
    writer.write_all(&(ONION_DATA_CUCKOO_HASHES as u32).to_le_bytes())?;
    writer.write_all(&bins_per_table.to_le_bytes())?;
    writer.write_all(&options.master_seed.to_le_bytes())?;
    writer.write_all(&(packed_entries as u32).to_le_bytes())?;
    writer.write_all(&[0u8; 4])?;
    if let Some(anchor) = anchor {
        anchor.write_to(&mut writer)?;
    }

    for table in tables {
        for &entry_id in table {
            writer.write_all(&entry_id.to_le_bytes())?;
        }
    }
    writer.flush()?;
    Ok(())
}

fn compute_bins_per_table(max_load: usize, slots_per_bin: usize) -> usize {
    (max_load as f64 / (slots_per_bin as f64 * CUCKOO_LOAD_FACTOR)).ceil() as usize
}

fn max_retry_bins(initial_bins: usize) -> usize {
    initial_bins.saturating_add(1024).max(initial_bins * 2)
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^= x >> 31;
    x
}

#[inline]
fn sh_a(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[0..8].try_into().unwrap())
}

#[inline]
fn sh_b(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[8..16].try_into().unwrap())
}

#[inline]
fn hash_int_for_group(id: u32, nonce: u64) -> u64 {
    splitmix64((id as u64).wrapping_add(nonce.wrapping_mul(GOLDEN_RATIO)))
}

fn derive_int_groups_3(id: u32, k: usize) -> [usize; CHUNK_PBC_HASHES] {
    let mut groups = [0usize; CHUNK_PBC_HASHES];
    let mut nonce = 0u64;
    let mut count = 0;
    while count < CHUNK_PBC_HASHES {
        let group = (hash_int_for_group(id, nonce) % k as u64) as usize;
        nonce += 1;
        if groups.iter().take(count).any(|&g| g == group) {
            continue;
        }
        groups[count] = group;
        count += 1;
    }
    groups
}

#[inline]
fn derive_cuckoo_key(master_seed: u64, group_id: usize, hash_fn: usize) -> u64 {
    splitmix64(
        master_seed
            .wrapping_add((group_id as u64).wrapping_mul(GOLDEN_RATIO))
            .wrapping_add((hash_fn as u64).wrapping_mul(CUCKOO_KEY_MIX)),
    )
}

#[inline]
fn cuckoo_hash_int(id: u32, key: u64, num_bins: usize) -> usize {
    (splitmix64((id as u64) ^ key) % num_bins as u64) as usize
}

fn cuckoo_insert_index(
    table: &mut [u32],
    index_data: &[u8],
    entries: &[usize],
    local_index: usize,
    keys: &[u64; INDEX_CUCKOO_HASHES],
    bins_per_table: usize,
) -> bool {
    let hash_fn = |idx: usize, hf: usize| -> usize {
        let offset = entries[idx] * INDEX_RECORD_SIZE_V3;
        let script_hash = &index_data[offset..offset + SCRIPT_HASH_SIZE_V3];
        cuckoo_hash_v3(script_hash, keys[hf], bins_per_table)
    };

    for hf in 0..INDEX_CUCKOO_HASHES {
        let bin = hash_fn(local_index, hf);
        let base = bin * INDEX_SLOTS_PER_BIN;
        for s in 0..INDEX_SLOTS_PER_BIN {
            if table[base + s] == EMPTY {
                table[base + s] = local_index as u32;
                return true;
            }
        }
    }

    let mut current = local_index;
    let mut current_bin = hash_fn(current, 0);
    for kick in 0..CUCKOO_MAX_KICKS {
        let base = current_bin * INDEX_SLOTS_PER_BIN;
        let evict_slot = kick % INDEX_SLOTS_PER_BIN;
        let evicted = table[base + evict_slot] as usize;
        table[base + evict_slot] = current as u32;

        let mut alt_bin = current_bin;
        for hf in 0..INDEX_CUCKOO_HASHES {
            let bin = hash_fn(evicted, hf);
            if bin != current_bin {
                alt_bin = bin;
                break;
            }
        }

        let alt_base = alt_bin * INDEX_SLOTS_PER_BIN;
        for s in 0..INDEX_SLOTS_PER_BIN {
            if table[alt_base + s] == EMPTY {
                table[alt_base + s] = evicted as u32;
                return true;
            }
        }

        current = evicted;
        current_bin = alt_bin;
    }

    false
}

fn cuckoo_insert_chunk(
    table: &mut [u32],
    chunk_ids: &[u32],
    local_index: usize,
    keys: &[u64; CHUNK_CUCKOO_HASHES],
    bins_per_table: usize,
) -> bool {
    let hash_fn = |idx: usize, hf: usize| -> usize {
        cuckoo_hash_int(chunk_ids[idx], keys[hf], bins_per_table)
    };

    for hf in 0..CHUNK_CUCKOO_HASHES {
        let bin = hash_fn(local_index, hf);
        let base = bin * CHUNK_SLOTS_PER_BIN;
        for s in 0..CHUNK_SLOTS_PER_BIN {
            if table[base + s] == EMPTY {
                table[base + s] = local_index as u32;
                return true;
            }
        }
    }

    let mut current = local_index;
    let mut current_bin = hash_fn(current, 0);
    for kick in 0..CUCKOO_MAX_KICKS {
        let base = current_bin * CHUNK_SLOTS_PER_BIN;
        let evict_slot = kick % CHUNK_SLOTS_PER_BIN;
        let evicted = table[base + evict_slot] as usize;
        table[base + evict_slot] = current as u32;

        let mut alt_bin = current_bin;
        for hf in 0..CHUNK_CUCKOO_HASHES {
            let bin = hash_fn(evicted, hf);
            if bin != current_bin {
                alt_bin = bin;
                break;
            }
        }

        let alt_base = alt_bin * CHUNK_SLOTS_PER_BIN;
        for s in 0..CHUNK_SLOTS_PER_BIN {
            if table[alt_base + s] == EMPTY {
                table[alt_base + s] = evicted as u32;
                return true;
            }
        }

        current = evicted;
        current_bin = alt_bin;
    }

    false
}

fn push_top_entry<const K: usize>(heap: &mut BinaryHeap<Reverse<TopEntry<K>>>, entry: TopEntry<K>) {
    if heap.len() < TOP_N {
        heap.push(Reverse(entry));
    } else if entry.0 > heap.peek().expect("heap nonempty").0 .0 {
        heap.pop();
        heap.push(Reverse(entry));
    }
}

fn write_top100<const K: usize>(
    path: &Path,
    heap: BinaryHeap<Reverse<TopEntry<K>>>,
) -> Result<(), PipelineError> {
    let mut entries: Vec<TopEntry<K>> = heap
        .into_sorted_vec()
        .into_iter()
        .map(|Reverse(e)| e)
        .collect();
    entries.reverse();
    let mut writer = BufWriter::new(File::create_new(path)?);
    for (data_len, script_hash, first_txid, first_vout) in entries {
        writer.write_all(&script_hash)?;
        writer.write_all(&first_txid)?;
        writer.write_all(&first_vout.to_le_bytes())?;
        writer.write_all(&(data_len as u32).to_le_bytes())?;
    }
    writer.flush()?;
    Ok(())
}

fn write_whales<const K: usize>(
    path: &Path,
    whale_entries: &mut Vec<([u8; K], usize)>,
    max_utxos_per_spk: usize,
) -> Result<(), PipelineError> {
    whale_entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut writer = BufWriter::new(File::create_new(path)?);
    writeln!(
        writer,
        "# Excluded whale addresses (>{max_utxos_per_spk} UTXOs per scriptPubKey)"
    )?;
    writeln!(writer, "# Format: script_hash_hex  utxo_count")?;
    for (script_hash, count) in whale_entries {
        writeln!(writer, "{}  {count}", hex::encode(script_hash))?;
    }
    writer.flush()?;
    Ok(())
}

fn serialize_group_sorted(entries: &[ShortenedEntry]) -> Vec<u8> {
    let mut data = Vec::with_capacity(entries.len() * (TXID_SIZE + 8) + 4);
    write_varint(&mut data, entries.len() as u64);
    for entry in entries {
        data.extend_from_slice(&entry.txid);
        write_varint(&mut data, entry.vout as u64);
        write_varint(&mut data, entry.amount);
    }
    data
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_varint_to_writer<W: Write>(writer: &mut W, mut value: u64) -> Result<(), PipelineError> {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        writer.write_all(&[byte])?;
        if value == 0 {
            return Ok(());
        }
    }
}

fn read_delta_u32(data: &[u8], pos: &mut usize, path: &Path) -> Result<u32, PipelineError> {
    let bytes = take_delta_bytes(data, pos, 4, path, "u32")?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_delta_varint(data: &[u8], pos: &mut usize, path: &Path) -> Result<u64, PipelineError> {
    let mut shift = 0u32;
    let mut value = 0u64;
    for _ in 0..10 {
        if *pos >= data.len() {
            return Err(PipelineError::InvalidDeltaFormat {
                path: path.to_path_buf(),
                reason: "truncated varint".to_owned(),
            });
        }
        let byte = data[*pos];
        *pos += 1;
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(PipelineError::InvalidDeltaFormat {
        path: path.to_path_buf(),
        reason: "varint exceeds 10 bytes".to_owned(),
    })
}

fn take_delta_bytes<'a>(
    data: &'a [u8],
    pos: &mut usize,
    len: usize,
    path: &Path,
    label: &str,
) -> Result<&'a [u8], PipelineError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| PipelineError::InvalidDeltaFormat {
            path: path.to_path_buf(),
            reason: format!("{label} offset overflow"),
        })?;
    if end > data.len() {
        return Err(PipelineError::InvalidDeltaFormat {
            path: path.to_path_buf(),
            reason: format!("truncated {label}: need {len} bytes at offset {}", *pos),
        });
    }
    let out = &data[*pos..end];
    *pos = end;
    Ok(out)
}

/// One script of a grouped delta: its 32-byte key and its delta body. The
/// file carries no key width, so a file of another key width leaves the
/// varint structure and is reported as malformed.
fn read_delta_group_body<'a>(
    data: &'a [u8],
    pos: &mut usize,
    path: &Path,
) -> Result<(&'a [u8], &'a [u8]), PipelineError> {
    let script_hash = take_delta_bytes(data, pos, SCRIPT_HASH_SIZE_V3, path, "script hash")?;
    let body_start = *pos;

    let spent = read_delta_varint(data, pos, path)?;
    for _ in 0..spent {
        take_delta_bytes(data, pos, TXID_SIZE, path, "spent txid")?;
        read_delta_varint(data, pos, path)?;
    }

    let new_utxos = read_delta_varint(data, pos, path)?;
    for _ in 0..new_utxos {
        take_delta_bytes(data, pos, TXID_SIZE, path, "new txid")?;
        read_delta_varint(data, pos, path)?;
        read_delta_varint(data, pos, path)?;
    }

    Ok((script_hash, &data[body_start..*pos]))
}

struct FlatEntryIter<const K: usize> {
    reader: BufReader<File>,
    buf: Vec<u8>,
}

impl<const K: usize> FlatEntryIter<K> {
    fn open(path: &Path) -> Result<Self, PipelineError> {
        Ok(Self {
            reader: BufReader::with_capacity(1024 * 1024, File::open(path)?),
            buf: vec![0u8; flat_entry_size::<K>()],
        })
    }
}

impl<const K: usize> Iterator for FlatEntryIter<K> {
    type Item = Result<FlatEntry<K>, PipelineError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.reader.read_exact(&mut self.buf) {
            Ok(()) => {
                let mut script_hash = [0u8; K];
                script_hash.copy_from_slice(&self.buf[..K]);
                let mut txid = [0u8; TXID_SIZE];
                txid.copy_from_slice(&self.buf[K..K + 32]);
                Some(Ok(FlatEntry {
                    script_hash,
                    txid,
                    vout: u32::from_le_bytes(self.buf[K + 32..K + 36].try_into().unwrap()),
                    amount: u64::from_le_bytes(self.buf[K + 36..K + 44].try_into().unwrap()),
                    height: u32::from_le_bytes(self.buf[K + 44..K + 48].try_into().unwrap()),
                }))
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => None,
            Err(e) => Some(Err(PipelineError::Io(e))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_matches_legacy_builder_encoding() {
        let mut out = Vec::new();
        for n in [0, 1, 127, 128, 255, 16_384] {
            write_varint(&mut out, n);
        }
        assert_eq!(
            out,
            [0x00, 0x01, 0x7f, 0x80, 0x01, 0xff, 0x01, 0x80, 0x80, 0x01]
        );
    }
}

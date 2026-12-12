//! DB schema selection: key widths, DB V3 hashing, header magics, schema
//! markers and the fingerprint-tag check.
//!
//! DB V2 keys a script by `HASH160(scriptPubKey)` (20 bytes); DB V3 by
//! `SHA-256(scriptPubKey)` (32 bytes). Every byte a DB V2 stage writes is
//! unchanged: the V3 forms below are separate functions and constants.

use super::*;

pub const SCRIPT_HASH_SIZE_V3: usize = 32;
pub const FLAT_UTXO_ENTRY_SIZE_V3: usize = utxosnapshot::FLAT_UTXO_ENTRY_SIZE_V3 as usize;
pub const INDEX_RECORD_SIZE_V3: usize = SCRIPT_HASH_SIZE_V3 + 4 + 1;
pub const ONION_INDEX_RECORD_SIZE_V3: usize = SCRIPT_HASH_SIZE_V3 + 4 + 2 + 1;
/// XOR'd into a legacy header magic by a DB V3 snapshot / delta table.
pub const ANCHOR_MAGIC_V3_SNAPSHOT_XOR: u64 = 0x0000_0003_0000_0000;
pub const ANCHOR_MAGIC_V3_DELTA_XOR: u64 = 0x0000_0004_0000_0000;
/// Binary Merkle sibling levels stored at the end of every DB V3 OnionPIR
/// INDEX bin and packed entry.
pub const ONION_IN_BIN_MERKLE_LEVELS: usize = 8;
pub const ONION_MERKLE_PATH_BYTES: usize = ONION_IN_BIN_MERKLE_LEVELS * MERKLE_HASH_SIZE;
pub const TAG_V3_DOMAIN: &[u8] = b"BitcoinPIR/tag/v3\0";

/// Content of the `<file>.schema` sidecar of a DB V3 intermediate.
const SCHEMA_MARKER_V3: &[u8] = b"3\n";

/// Partition(1), script key, input ordinal(8), shortened entry(48).
pub(super) const GROUP_SORT_RECORD_SIZE: usize = 1 + SCRIPT_HASH_SIZE + 8 + 48;
pub(super) const GROUP_SORT_RECORD_SIZE_V3: usize = 1 + SCRIPT_HASH_SIZE_V3 + 8 + 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Schema {
    /// 20-byte HASH160 script keys, `splitmix64` tags, sibling-row Onion Merkle.
    #[default]
    V2,
    /// 32-byte SHA-256 script keys, keyed SHA-256 tags, in-bin Onion Merkle.
    V3,
}

impl Schema {
    pub fn script_hash_size(self) -> usize {
        match self {
            Schema::V2 => SCRIPT_HASH_SIZE,
            Schema::V3 => SCRIPT_HASH_SIZE_V3,
        }
    }

    pub fn flat_entry_size(self) -> usize {
        match self {
            Schema::V2 => FLAT_UTXO_ENTRY_SIZE,
            Schema::V3 => FLAT_UTXO_ENTRY_SIZE_V3,
        }
    }

    pub fn index_record_size(self) -> usize {
        match self {
            Schema::V2 => INDEX_RECORD_SIZE,
            Schema::V3 => INDEX_RECORD_SIZE_V3,
        }
    }

    pub fn onion_index_record_size(self) -> usize {
        match self {
            Schema::V2 => ONION_INDEX_RECORD_SIZE,
            Schema::V3 => ONION_INDEX_RECORD_SIZE_V3,
        }
    }

    /// Bytes of one OnionPIR bin that hold slots or packed UTXO data: all of
    /// it in DB V2; in DB V3 the last [`ONION_MERKLE_PATH_BYTES`] are the
    /// bin's Merkle path.
    pub fn onion_payload_size(self, entry_size: usize) -> Result<usize, PipelineError> {
        match self {
            Schema::V2 => Ok(entry_size),
            Schema::V3 => entry_size
                .checked_sub(ONION_MERKLE_PATH_BYTES)
                .filter(|&payload| payload > 0)
                .ok_or(PipelineError::InvalidOnionEntrySize(entry_size)),
        }
    }

    pub(super) fn derive_groups_3(self, script_hash: &[u8], k: usize) -> [usize; 3] {
        match self {
            Schema::V2 => derive_groups_3(script_hash, k),
            Schema::V3 => derive_groups_3_v3(script_hash, k),
        }
    }

    #[inline]
    pub(super) fn cuckoo_hash(self, script_hash: &[u8], key: u64, num_bins: usize) -> usize {
        match self {
            Schema::V2 => cuckoo_hash(script_hash, key, num_bins),
            Schema::V3 => cuckoo_hash_v3(script_hash, key, num_bins),
        }
    }

    /// The 8 tag bytes of an INDEX slot.
    #[inline]
    pub(super) fn tag(self, tag_seed: u64, script_hash: &[u8]) -> [u8; 8] {
        match self {
            Schema::V2 => compute_tag(tag_seed, script_hash).to_le_bytes(),
            Schema::V3 => compute_tag_v3(tag_seed, script_hash),
        }
    }

    /// Header magic of an anchored table. A DB V3 table always has an
    /// anchor: its seeds and tags are derived from it.
    pub(super) fn magic(
        self,
        legacy_magic: u64,
        anchor: Option<&HeaderAnchorBytes>,
    ) -> Result<u64, PipelineError> {
        match (self, anchor) {
            (Schema::V2, anchor) => Ok(cuckoo_magic(legacy_magic, anchor)),
            (Schema::V3, Some(HeaderAnchorBytes::Snapshot(_))) => {
                Ok(legacy_magic ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR)
            }
            (Schema::V3, Some(HeaderAnchorBytes::Delta(_))) => {
                Ok(legacy_magic ^ ANCHOR_MAGIC_V3_DELTA_XOR)
            }
            (Schema::V3, None) => Err(PipelineError::SchemaRequiresAnchor),
        }
    }

    /// Anchor length selected by `magic`, if it is a magic of this schema.
    pub(super) fn anchor_len(self, magic: u64, legacy_magic: u64) -> Option<usize> {
        let xor = magic ^ legacy_magic;
        match self {
            Schema::V2 if xor == 0 => Some(0),
            Schema::V2 if xor == ANCHOR_MAGIC_SNAPSHOT_XOR => Some(CHAIN_ANCHOR_BYTES),
            Schema::V2 if xor == ANCHOR_MAGIC_DELTA_XOR => Some(DELTA_ANCHOR_BYTES),
            Schema::V3 if xor == ANCHOR_MAGIC_V3_SNAPSHOT_XOR => Some(CHAIN_ANCHOR_BYTES),
            Schema::V3 if xor == ANCHOR_MAGIC_V3_DELTA_XOR => Some(DELTA_ANCHOR_BYTES),
            _ => None,
        }
    }
}

// ─── DB V3 hashing ──────────────────────────────────────────────────────────

#[inline]
fn sh_c64(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[16..24].try_into().unwrap())
}

#[inline]
fn sh_d(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[24..32].try_into().unwrap())
}

#[inline]
pub(super) fn hash_for_group_v3(script_hash: &[u8], nonce: u64) -> u64 {
    let h = sh_a(script_hash).wrapping_add(nonce.wrapping_mul(GOLDEN_RATIO));
    let h = splitmix64(h ^ sh_b(script_hash));
    splitmix64((h ^ sh_c64(script_hash)) ^ sh_d(script_hash))
}

pub(super) fn derive_groups_3_v3(script_hash: &[u8], k: usize) -> [usize; INDEX_PBC_HASHES] {
    let mut groups = [0usize; INDEX_PBC_HASHES];
    let mut nonce = 0u64;
    let mut count = 0;
    while count < INDEX_PBC_HASHES {
        let group = (hash_for_group_v3(script_hash, nonce) % k as u64) as usize;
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
pub(super) fn cuckoo_hash_v3(script_hash: &[u8], key: u64, num_bins: usize) -> usize {
    let h = sh_a(script_hash) ^ key;
    let h = splitmix64(h ^ sh_b(script_hash));
    (splitmix64((h ^ sh_c64(script_hash)) ^ sh_d(script_hash)) % num_bins as u64) as usize
}

/// First 8 bytes of `SHA-256("BitcoinPIR/tag/v3\0" || tag_seed_le || key)`.
/// The seed is inside the hash, so whether two keys share a tag depends on
/// the anchor block the seed derives from.
#[inline]
pub(super) fn compute_tag_v3(tag_seed: u64, script_hash: &[u8]) -> [u8; 8] {
    debug_assert_eq!(script_hash.len(), SCRIPT_HASH_SIZE_V3);
    let mut h = Sha256::new();
    h.update(TAG_V3_DOMAIN);
    h.update(tag_seed.to_le_bytes());
    h.update(script_hash);
    let digest = h.finalize();
    digest[..8].try_into().unwrap()
}

// ─── Fingerprint-tag check ──────────────────────────────────────────────────

/// An INDEX slot holds no script key: a client takes the slot whose tag
/// equals the tag of its script. Two keys of one PBC group with the same tag
/// could be served each other's UTXOs, and a key with tag 0 reads as an empty
/// slot. A DB V3 tag depends on the anchor block, so such a build is refused
/// (another anchor height has other tags) rather than searched around.
/// Sorts `tags`.
pub(super) fn check_group_tags(
    table: &'static str,
    group_id: usize,
    tags: &mut [u64],
) -> Result<(), PipelineError> {
    tags.sort_unstable();
    if tags.first() == Some(&0) {
        return Err(PipelineError::ZeroIndexTag { table, group_id });
    }
    match tags.windows(2).find(|pair| pair[0] == pair[1]) {
        Some(pair) => Err(PipelineError::SharedIndexTag {
            table,
            group_id,
            tag: pair[0],
        }),
        None => Ok(()),
    }
}

// ─── Schema markers ─────────────────────────────────────────────────────────

/// `<artifact>.schema`: the sidecar that marks a headerless intermediate
/// (flat UTXO set, INDEX records, Onion INDEX records, grouped delta) as DB
/// V3. Such files differ between schemas only in key width, which a length
/// check cannot tell apart. A DB V2 artifact has no sidecar, so DB V2 build
/// directories are unchanged.
pub fn schema_marker_path(artifact: impl AsRef<Path>) -> PathBuf {
    let mut name = artifact.as_ref().as_os_str().to_owned();
    name.push(".schema");
    PathBuf::from(name)
}

/// Check that `artifact` was written for `schema`.
pub fn require_schema_marker(
    artifact: impl AsRef<Path>,
    schema: Schema,
) -> Result<(), PipelineError> {
    let artifact = artifact.as_ref();
    let path = schema_marker_path(artifact);
    let marked_v3 = match std::fs::read(&path) {
        Ok(bytes) if bytes == SCHEMA_MARKER_V3 => true,
        Ok(_) => {
            return Err(PipelineError::SchemaMismatch {
                path,
                reason: "schema marker is not `3`".into(),
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(PipelineError::Io(e)),
    };
    match (marked_v3, schema) {
        (true, Schema::V2) => Err(PipelineError::SchemaMismatch {
            path: artifact.to_path_buf(),
            reason: "is a DB V3 artifact: run this stage with --schema-v3".into(),
        }),
        (false, Schema::V3) => Err(PipelineError::SchemaMismatch {
            path: artifact.to_path_buf(),
            reason: "is not marked DB V3: --schema-v3 needs inputs built with --schema-v3".into(),
        }),
        _ => Ok(()),
    }
}

/// Mark `artifact` as written for `schema`. Called before the artifact is
/// renamed into place, so a DB V3 file is never visible without its marker.
/// DB V2 writes nothing.
pub fn record_schema_marker(
    artifact: impl AsRef<Path>,
    schema: Schema,
) -> Result<(), PipelineError> {
    if schema == Schema::V3 {
        std::fs::write(schema_marker_path(artifact), SCHEMA_MARKER_V3)?;
    }
    Ok(())
}

/// A marker left beside a path about to be written would relabel the new
/// file, so it is treated like an existing output.
pub fn refuse_stale_schema_marker(artifact: impl AsRef<Path>) -> Result<(), PipelineError> {
    let path = schema_marker_path(artifact);
    if path.exists() {
        return Err(PipelineError::OutputExists(path));
    }
    Ok(())
}

/// The INDEX records written next to a chunk file by the same stage. The
/// chunk file itself carries no script key and has no marker; the records
/// do.
pub(super) fn sibling_index_records(chunks_path: &Path) -> Option<PathBuf> {
    let name = match chunks_path.file_name()?.to_str()? {
        UTXO_CHUNKS_FILENAME => UTXO_CHUNKS_INDEX_FILENAME,
        DELTA_CHUNKS_FILENAME => DELTA_INDEX_FILENAME,
        ONION_PACKED_ENTRIES_FILENAME => ONION_INDEX_FILENAME,
        _ => return None,
    };
    Some(chunks_path.with_file_name(name))
}

/// [`require_schema_marker`] for a file without script keys, through the
/// records of [`sibling_index_records`]. A DB V3 stage refuses a file whose
/// records it cannot locate; a DB V2 stage keeps accepting any file name.
pub(super) fn require_sibling_schema_marker(
    chunks_path: &Path,
    schema: Schema,
) -> Result<(), PipelineError> {
    match (sibling_index_records(chunks_path), schema) {
        (Some(records), _) => require_schema_marker(records, schema),
        (None, Schema::V2) => Ok(()),
        (None, Schema::V3) => Err(PipelineError::SchemaMismatch {
            path: chunks_path.to_path_buf(),
            reason: "has no INDEX records beside it to tell its DB schema".into(),
        }),
    }
}

#[cfg(test)]
mod tests;

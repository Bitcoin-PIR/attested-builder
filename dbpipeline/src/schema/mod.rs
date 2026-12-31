//! The DB V4 format: key widths, hashing, header magics, schema markers and
//! the fingerprint-tag check.
//!
//! DB V4 keys a script by `SHA-256(scriptPubKey)` (32 bytes), tags INDEX
//! slots with a keyed SHA-256, and stores the OnionPIR Merkle paths inside
//! the bins (OnionPIR-only, no DPF cuckoo or bucket Merkle tables).

use super::*;

pub const SCRIPT_HASH_SIZE_V3: usize = 32;
pub const FLAT_UTXO_ENTRY_SIZE_V3: usize = utxosnapshot::FLAT_UTXO_ENTRY_SIZE_V3 as usize;
pub const INDEX_RECORD_SIZE_V3: usize = SCRIPT_HASH_SIZE_V3 + 4 + 1;
pub const ONION_INDEX_RECORD_SIZE_V3: usize = SCRIPT_HASH_SIZE_V3 + 4 + 2 + 1;
/// XOR'd into a base header magic by a DB V4 snapshot / delta table.
pub const ANCHOR_MAGIC_V4_SNAPSHOT_XOR: u64 = 0x0000_0005_0000_0000;
pub const ANCHOR_MAGIC_V4_DELTA_XOR: u64 = 0x0000_0006_0000_0000;
/// Binary Merkle sibling levels stored at the end of every DB V4 OnionPIR
/// INDEX bin and packed entry.
pub const ONION_IN_BIN_MERKLE_LEVELS: usize = 8;
pub const ONION_MERKLE_PATH_BYTES: usize = ONION_IN_BIN_MERKLE_LEVELS * MERKLE_HASH_SIZE;
pub const TAG_V3_DOMAIN: &[u8] = b"BitcoinPIR/tag/v3\0";

/// Content of the `<file>.schema` sidecar of a DB V4 intermediate.
const SCHEMA_MARKER_V4: &[u8] = b"4\n";

/// Partition(1), script key, input ordinal(8), shortened entry(48).
pub(super) const GROUP_SORT_RECORD_SIZE_V3: usize = 1 + SCRIPT_HASH_SIZE_V3 + 8 + 48;

/// Bytes of one OnionPIR bin that hold slots or packed UTXO data: the last
/// [`ONION_MERKLE_PATH_BYTES`] are the bin's Merkle path.
pub fn onion_payload_size(entry_size: usize) -> Result<usize, PipelineError> {
    entry_size
        .checked_sub(ONION_MERKLE_PATH_BYTES)
        .filter(|&payload| payload > 0)
        .ok_or(PipelineError::InvalidOnionEntrySize(entry_size))
}

/// Header magic of an anchored table. A DB V4 table always has an anchor:
/// its seeds and tags are derived from it.
pub(super) fn magic(
    base_magic: u64,
    anchor: Option<&HeaderAnchorBytes>,
) -> Result<u64, PipelineError> {
    match anchor {
        Some(HeaderAnchorBytes::Snapshot(_)) => Ok(base_magic ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR),
        Some(HeaderAnchorBytes::Delta(_)) => Ok(base_magic ^ ANCHOR_MAGIC_V4_DELTA_XOR),
        None => Err(PipelineError::SchemaRequiresAnchor),
    }
}

/// Anchor length selected by `magic`, if it is a DB V4 magic of the table
/// whose base magic is `base_magic`.
pub(super) fn anchor_len(magic: u64, base_magic: u64) -> Option<usize> {
    match magic ^ base_magic {
        ANCHOR_MAGIC_V4_SNAPSHOT_XOR => Some(CHAIN_ANCHOR_BYTES),
        ANCHOR_MAGIC_V4_DELTA_XOR => Some(DELTA_ANCHOR_BYTES),
        _ => None,
    }
}

// ─── Hashing ────────────────────────────────────────────────────────────────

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
/// V3. Such files carry no key width, which a length check cannot tell
/// apart from records of another width.
pub fn schema_marker_path(artifact: impl AsRef<Path>) -> PathBuf {
    let mut name = artifact.as_ref().as_os_str().to_owned();
    name.push(".schema");
    PathBuf::from(name)
}

/// Check that `artifact` was written by a DB V4 stage.
pub fn require_schema_marker(artifact: impl AsRef<Path>) -> Result<(), PipelineError> {
    let artifact = artifact.as_ref();
    let path = schema_marker_path(artifact);
    match std::fs::read(&path) {
        Ok(bytes) if bytes == SCHEMA_MARKER_V4 => Ok(()),
        Ok(_) => Err(PipelineError::SchemaMismatch {
            path,
            reason: "schema marker is not `4`".into(),
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(PipelineError::SchemaMismatch {
            path: artifact.to_path_buf(),
            reason: "is not marked DB V4: a stage takes inputs written by a DB V4 stage".into(),
        }),
        Err(e) => Err(PipelineError::Io(e)),
    }
}

/// Mark `artifact` as DB V4. Called before the artifact is renamed into
/// place, so a DB V4 file is never visible without its marker.
pub fn record_schema_marker(artifact: impl AsRef<Path>) -> Result<(), PipelineError> {
    std::fs::write(schema_marker_path(artifact), SCHEMA_MARKER_V4)?;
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
/// records of [`sibling_index_records`]. A file whose records cannot be
/// located is refused.
pub(super) fn require_sibling_schema_marker(chunks_path: &Path) -> Result<(), PipelineError> {
    match sibling_index_records(chunks_path) {
        Some(records) => require_schema_marker(records),
        None => Err(PipelineError::SchemaMismatch {
            path: chunks_path.to_path_buf(),
            reason: "has no INDEX records beside it to tell its DB schema".into(),
        }),
    }
}

#[cfg(test)]
mod tests;

//! DB V3 OnionPIR Merkle: binary trees whose bottom 8 sibling levels are
//! stored inside the bins.
//!
//! Every OnionPIR plaintext of a DB V3 database (an INDEX bin or a packed
//! CHUNK entry) is `payload || path`: its last [`ONION_MERKLE_PATH_BYTES`]
//! hold the sibling hashes of the bottom [`ONION_IN_BIN_MERKLE_LEVELS`]
//! levels of a binary Merkle tree, leaf level first. There are 75 INDEX
//! trees, one per PBC group over that group's bins, and one CHUNK tree over
//! all packed entries. A leaf hash binds the leaf's position and covers the
//! payload only, so it does not depend on the path stored next to it.
//!
//! A level has `ceil(n / 2)` parents of its `n` nodes; a node without a
//! right-hand sibling is paired with the zero hash. A tree always has at
//! least 8 levels above its leaves, so every leaf has a full path, and the
//! public tree-top is the level-8 nodes. There are no bin-hash files and no
//! sibling-row files.

use super::*;

#[cfg(test)]
mod tests;

const INDEX_LEAF_DOMAIN: &[u8] = b"BPIR_ONION_INDEX_V3\0";
const ENTRY_LEAF_DOMAIN: &[u8] = b"BPIR_ONION_ENTRY_V3\0";
const SUPER_ROOT_DOMAIN: &[u8] = b"BPIR_ONION_SUPER_ROOT_V3\0";
/// Arity written in a tree-top record.
const TREE_ARITY: u16 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionMerkleV3BuildReport {
    pub index_k: u32,
    pub index_bins_per_table: u32,
    pub total_packed_entries: u32,
    pub in_bin_levels: u16,
    pub tree_count: u32,
    pub index_tree_top_nodes: u32,
    pub chunk_tree_top_nodes: u32,
    pub tree_tops_file_bytes: u64,
    pub roots_file_bytes: u64,
    pub super_root: [u8; MERKLE_HASH_SIZE],
}

/// Leaf hash of INDEX bin `bin` of PBC group `group`.
fn index_leaf_hash(group: u16, bin: u32, payload: &[u8]) -> Hash256 {
    let mut h = Sha256::new();
    h.update(INDEX_LEAF_DOMAIN);
    h.update(group.to_le_bytes());
    h.update(bin.to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

/// Leaf hash of packed CHUNK entry `entry_id`.
fn entry_leaf_hash(entry_id: u32, payload: &[u8]) -> Hash256 {
    let mut h = Sha256::new();
    h.update(ENTRY_LEAF_DOMAIN);
    h.update(entry_id.to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

/// The root a database proof commits to: the INDEX roots in group order,
/// then the CHUNK root.
fn onion_super_root(index_roots: &[Hash256], chunk_root: &Hash256) -> Hash256 {
    let mut h = Sha256::new();
    h.update(SUPER_ROOT_DOMAIN);
    for root in index_roots {
        h.update(root);
    }
    h.update(chunk_root);
    h.finalize().into()
}

fn parent_level(level: &[Hash256]) -> Vec<Hash256> {
    level
        .chunks(2)
        .map(|pair| compute_parent_n(&[pair[0], *pair.get(1).unwrap_or(&ZERO_HASH)]))
        .collect()
}

/// One tree with all levels in memory.
struct Tree {
    /// `levels[0]` are the leaves; the last level is the root alone.
    levels: Vec<Vec<Hash256>>,
}

impl Tree {
    /// `None` for no leaves.
    fn build(leaves: Vec<Hash256>) -> Option<Self> {
        if leaves.is_empty() {
            return None;
        }
        let mut levels = vec![leaves];
        while levels.len() <= ONION_IN_BIN_MERKLE_LEVELS || levels.last().unwrap().len() > 1 {
            let next = parent_level(levels.last().unwrap());
            levels.push(next);
        }
        Some(Self { levels })
    }

    fn root(&self) -> Hash256 {
        self.levels.last().unwrap()[0]
    }

    /// The level-8 nodes: the public tree-top.
    fn top(&self) -> &[Hash256] {
        &self.levels[ONION_IN_BIN_MERKLE_LEVELS]
    }

    /// Write the path of leaf `leaf` into `out`.
    fn write_path(&self, leaf: usize, out: &mut [u8]) {
        debug_assert_eq!(out.len(), ONION_MERKLE_PATH_BYTES);
        for (level, slot) in out.chunks_exact_mut(MERKLE_HASH_SIZE).enumerate() {
            let sibling = (leaf >> level) ^ 1;
            slot.copy_from_slice(self.levels[level].get(sibling).unwrap_or(&ZERO_HASH));
        }
    }
}

/// One tree's tree-top record: the per-tree layout of the DB V2 blob with a
/// single cached level, the level-8 nodes.
fn write_tree_top(out: &mut Vec<u8>, tree: &Tree) {
    let top = tree.top();
    out.push(ONION_IN_BIN_MERKLE_LEVELS as u8);
    out.extend_from_slice(&(top.len() as u32).to_le_bytes());
    out.extend_from_slice(&TREE_ARITY.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&(top.len() as u32).to_le_bytes());
    for hash in top {
        out.extend_from_slice(hash);
    }
}

/// The three Merkle files that follow from the trees.
struct MerkleFiles {
    tree_tops: Vec<u8>,
    roots: Vec<u8>,
    super_root: Hash256,
}

fn merkle_files(index_trees: &[Tree], chunk_tree: &Tree) -> MerkleFiles {
    let mut tree_tops = Vec::new();
    tree_tops.extend_from_slice(&((index_trees.len() + 1) as u32).to_le_bytes());
    for tree in index_trees.iter().chain(std::iter::once(chunk_tree)) {
        write_tree_top(&mut tree_tops, tree);
    }
    let index_roots: Vec<Hash256> = index_trees.iter().map(Tree::root).collect();
    let chunk_root = chunk_tree.root();
    let mut roots = Vec::with_capacity((index_roots.len() + 1) * MERKLE_HASH_SIZE);
    for root in index_roots.iter().chain(std::iter::once(&chunk_root)) {
        roots.extend_from_slice(root);
    }
    MerkleFiles {
        tree_tops,
        roots,
        super_root: onion_super_root(&index_roots, &chunk_root),
    }
}

/// Geometry of a DB V3 Onion directory, from its two headers and file sizes.
struct Layout {
    entry_size: usize,
    payload: usize,
    index_bins: usize,
    index_slots: usize,
    index_master_seed: u64,
    index_tag_seed: u64,
    chunk_bins: usize,
    chunk_header_size: usize,
    chunk_master_seed: u64,
    total_packed_entries: u32,
    anchor_bytes: Vec<u8>,
}

fn invalid(message: String) -> PipelineError {
    PipelineError::InvalidExistingOnionLayout(message)
}

/// Anchor length of a DB V3 Onion header; a DB V2 or legacy magic is the
/// other schema's file, anything else is not an Onion header.
fn v3_anchor_len(path: &Path, magic: u64, legacy_magic: u64) -> Result<usize, PipelineError> {
    if let Some(len) = Schema::V3.anchor_len(magic, legacy_magic) {
        return Ok(len);
    }
    if Schema::V2.anchor_len(magic, legacy_magic).is_some() {
        return Err(PipelineError::SchemaMismatch {
            path: path.to_path_buf(),
            reason: format!("header magic 0x{magic:016x} is a DB V2 table, not DB V3"),
        });
    }
    Err(invalid(format!(
        "{} has unknown Onion header magic 0x{magic:016x}",
        path.display()
    )))
}

/// Read and cross-check `onion_index_meta.bin` and the header of
/// `onion_chunk_cuckoo.bin`. `entry_size` is given by the caller or, for
/// `None`, recovered from the size of the INDEX bins file.
fn read_layout(
    meta_path: &Path,
    chunk_cuckoo_path: &Path,
    index_bins_path: &Path,
    packed_path: &Path,
    entry_size: Option<usize>,
) -> Result<Layout, PipelineError> {
    let meta = std::fs::read(meta_path)?;
    if meta.len() < ONION_INDEX_META_HEADER_SIZE {
        return Err(invalid(format!("{} is truncated", meta_path.display())));
    }
    let anchor_len = v3_anchor_len(
        meta_path,
        u64::from_le_bytes(meta[0..8].try_into().unwrap()),
        ONION_INDEX_META_MAGIC,
    )?;
    if meta.len() != ONION_INDEX_META_HEADER_SIZE + anchor_len {
        return Err(invalid(format!(
            "{} has wrong length: expected {}, got {}",
            meta_path.display(),
            ONION_INDEX_META_HEADER_SIZE + anchor_len,
            meta.len()
        )));
    }
    let index_k = u32::from_le_bytes(meta[8..12].try_into().unwrap());
    let index_hashes = u32::from_le_bytes(meta[12..16].try_into().unwrap());
    let index_slots = u32::from_le_bytes(meta[16..20].try_into().unwrap()) as usize;
    let index_bins = u32::from_le_bytes(meta[20..24].try_into().unwrap()) as usize;
    let index_master_seed = u64::from_le_bytes(meta[24..32].try_into().unwrap());
    let index_tag_seed = u64::from_le_bytes(meta[32..40].try_into().unwrap());
    let index_slot_size = u32::from_le_bytes(meta[40..44].try_into().unwrap());
    if index_k != INDEX_K as u32
        || index_hashes != ONION_INDEX_CUCKOO_HASHES as u32
        || index_slot_size != ONION_INDEX_SLOT_SIZE as u32
        || index_slots == 0
        || index_bins == 0
    {
        return Err(invalid(format!(
            "bad index geometry: k={index_k} hashes={index_hashes} slots={index_slots} bins={index_bins} slot_size={index_slot_size}"
        )));
    }
    let anchor_bytes = meta[ONION_INDEX_META_HEADER_SIZE..].to_vec();

    let chunk_file = File::open(chunk_cuckoo_path)?;
    let mut chunk_header = [0u8; ONION_DATA_CUCKOO_HEADER_SIZE];
    chunk_file.read_exact_at(&mut chunk_header, 0)?;
    let chunk_anchor_len = v3_anchor_len(
        chunk_cuckoo_path,
        u64::from_le_bytes(chunk_header[0..8].try_into().unwrap()),
        ONION_DATA_CUCKOO_MAGIC,
    )?;
    let chunk_k = u32::from_le_bytes(chunk_header[8..12].try_into().unwrap());
    let chunk_hashes = u32::from_le_bytes(chunk_header[12..16].try_into().unwrap());
    let chunk_bins = u32::from_le_bytes(chunk_header[16..20].try_into().unwrap()) as usize;
    let chunk_master_seed = u64::from_le_bytes(chunk_header[20..28].try_into().unwrap());
    let total_packed_entries = u32::from_le_bytes(chunk_header[28..32].try_into().unwrap());
    if chunk_k != CHUNK_K as u32
        || chunk_hashes != ONION_DATA_CUCKOO_HASHES as u32
        || chunk_bins == 0
        || total_packed_entries == 0
        || chunk_header[32..36] != [0u8; 4]
    {
        return Err(invalid(format!(
            "bad chunk geometry: k={chunk_k} hashes={chunk_hashes} bins={chunk_bins} entries={total_packed_entries} reserved={:?}",
            &chunk_header[32..36]
        )));
    }
    let chunk_header_size = ONION_DATA_CUCKOO_HEADER_SIZE + chunk_anchor_len;
    let expected_chunk_bytes = chunk_header_size as u64 + CHUNK_K as u64 * chunk_bins as u64 * 4;
    let actual_chunk_bytes = chunk_file.metadata()?.len();
    if actual_chunk_bytes != expected_chunk_bytes {
        return Err(invalid(format!(
            "{} has wrong length: expected {expected_chunk_bytes}, got {actual_chunk_bytes}",
            chunk_cuckoo_path.display()
        )));
    }
    let mut chunk_anchor = vec![0u8; chunk_anchor_len];
    chunk_file.read_exact_at(&mut chunk_anchor, ONION_DATA_CUCKOO_HEADER_SIZE as u64)?;
    if chunk_anchor != anchor_bytes {
        return Err(invalid("index and chunk anchors differ".into()));
    }

    let index_bins_bytes = std::fs::metadata(index_bins_path)?.len();
    let total_index_bins = INDEX_K as u64 * index_bins as u64;
    let entry_size = match entry_size {
        Some(entry_size) => entry_size,
        None => {
            if index_bins_bytes % total_index_bins != 0 {
                return Err(invalid(format!(
                    "{} length is not a whole number of bins per group",
                    index_bins_path.display()
                )));
            }
            let entry_size = index_bins_bytes / total_index_bins;
            if entry_size == 0 || entry_size > u16::MAX as u64 {
                return Err(invalid(format!("invalid Onion entry size {entry_size}")));
            }
            entry_size as usize
        }
    };
    validate_onion_entry_size(entry_size)?;
    let payload = Schema::V3.onion_payload_size(entry_size)?;
    if index_bins_bytes != total_index_bins * entry_size as u64 {
        return Err(invalid(format!(
            "{} length does not match index geometry",
            index_bins_path.display()
        )));
    }
    if index_slots != payload / ONION_INDEX_SLOT_SIZE {
        return Err(invalid(format!(
            "index slots per bin {index_slots} do not match entry-derived value {}",
            payload / ONION_INDEX_SLOT_SIZE
        )));
    }
    if std::fs::metadata(packed_path)?.len() != total_packed_entries as u64 * entry_size as u64 {
        return Err(invalid(format!(
            "{} length does not match total_packed_entries * entry_size",
            packed_path.display()
        )));
    }

    Ok(Layout {
        entry_size,
        payload,
        index_bins,
        index_slots,
        index_master_seed,
        index_tag_seed,
        chunk_bins,
        chunk_header_size,
        chunk_master_seed,
        total_packed_entries,
        anchor_bytes,
    })
}

/// Compute the 75 INDEX trees and the CHUNK tree of a DB V3 Onion database
/// and write every leaf's path into `onion_index_bins.bin` and
/// `onion_packed_entries.bin` **in place**; then write the tree-tops, the
/// roots and the super-root into `out_dir`.
///
/// This has to run before those two files are hashed, staged or served:
/// their final bytes exist only afterwards. `onion_index_meta.bin` is read
/// beside the INDEX bins and `onion_chunk_cuckoo.bin` beside the packed
/// entries; both must carry a DB V3 header. Every path area must still be
/// zero, as the packing and INDEX stages leave it, so a DB V2 file or a file
/// that already holds paths is refused before anything is written.
pub fn build_onion_merkle_v3(
    index_bins_path: impl AsRef<Path>,
    packed_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    entry_size: usize,
) -> Result<OnionMerkleV3BuildReport, PipelineError> {
    let index_bins_path = index_bins_path.as_ref();
    let packed_path = packed_path.as_ref();
    let out_dir = out_dir.as_ref();
    validate_onion_entry_size(entry_size)?;
    Schema::V3.onion_payload_size(entry_size)?;
    let layout = read_layout(
        &index_bins_path.with_file_name(ONION_INDEX_META_FILENAME),
        &packed_path.with_file_name(ONION_CHUNK_CUCKOO_FILENAME),
        index_bins_path,
        packed_path,
        Some(entry_size),
    )?;
    std::fs::create_dir_all(out_dir)?;

    let output_paths = [
        out_dir.join(ONION_MERKLE_TREE_TOPS_FILENAME),
        out_dir.join(ONION_MERKLE_ROOTS_FILENAME),
        out_dir.join(ONION_MERKLE_ROOT_FILENAME),
    ];
    for path in &output_paths {
        if path.exists() {
            return Err(PipelineError::OutputExists(path.clone()));
        }
        let tmp = temp_path(path);
        if tmp.exists() {
            return Err(PipelineError::OutputExists(tmp));
        }
    }

    let result = build_onion_merkle_v3_inner(index_bins_path, packed_path, &layout, &output_paths);
    match result {
        Ok(report) => {
            for path in &output_paths {
                std::fs::rename(temp_path(path), path)?;
            }
            Ok(report)
        }
        Err(e) => {
            for path in &output_paths {
                let _ = std::fs::remove_file(temp_path(path));
            }
            Err(e)
        }
    }
}

fn build_onion_merkle_v3_inner(
    index_bins_path: &Path,
    packed_path: &Path,
    layout: &Layout,
    output_paths: &[PathBuf; 3],
) -> Result<OnionMerkleV3BuildReport, PipelineError> {
    let entry_size = layout.entry_size;
    let payload = layout.payload;

    // Hash everything before the first write: a refused input stays as it was.
    let mut index_trees = Vec::with_capacity(INDEX_K);
    {
        let mut reader = BufReader::with_capacity(1024 * 1024, File::open(index_bins_path)?);
        let mut bin = vec![0u8; entry_size];
        for group in 0..INDEX_K {
            let mut leaves = Vec::with_capacity(layout.index_bins);
            for bin_index in 0..layout.index_bins {
                reader.read_exact(&mut bin)?;
                require_empty_path(index_bins_path, &bin[payload..])?;
                leaves.push(index_leaf_hash(
                    group as u16,
                    bin_index as u32,
                    &bin[..payload],
                ));
            }
            index_trees.push(Tree::build(leaves).expect("a group has bins"));
        }
    }
    let chunk_tree = {
        let mut reader = BufReader::with_capacity(1024 * 1024, File::open(packed_path)?);
        let mut entry = vec![0u8; entry_size];
        let mut leaves = Vec::with_capacity(layout.total_packed_entries as usize);
        for entry_id in 0..layout.total_packed_entries {
            reader.read_exact(&mut entry)?;
            require_empty_path(packed_path, &entry[payload..])?;
            leaves.push(entry_leaf_hash(entry_id, &entry[..payload]));
        }
        Tree::build(leaves).expect("at least one packed entry")
    };

    let files = merkle_files(&index_trees, &chunk_tree);
    for (path, bytes) in output_paths.iter().zip([
        files.tree_tops.as_slice(),
        files.roots.as_slice(),
        files.super_root.as_slice(),
    ]) {
        let mut file = File::create_new(temp_path(path))?;
        file.write_all(bytes)?;
        file.flush()?;
    }

    let mut path = [0u8; ONION_MERKLE_PATH_BYTES];
    let index_bins_file = std::fs::OpenOptions::new()
        .write(true)
        .open(index_bins_path)?;
    for (group, tree) in index_trees.iter().enumerate() {
        for bin_index in 0..layout.index_bins {
            tree.write_path(bin_index, &mut path);
            let bin_start = (group * layout.index_bins + bin_index) as u64 * entry_size as u64;
            index_bins_file.write_all_at(&path, bin_start + payload as u64)?;
        }
    }
    index_bins_file.sync_data()?;
    let packed_file = std::fs::OpenOptions::new().write(true).open(packed_path)?;
    for entry_id in 0..layout.total_packed_entries as usize {
        chunk_tree.write_path(entry_id, &mut path);
        packed_file.write_all_at(&path, entry_id as u64 * entry_size as u64 + payload as u64)?;
    }
    packed_file.sync_data()?;

    Ok(OnionMerkleV3BuildReport {
        index_k: INDEX_K as u32,
        index_bins_per_table: layout.index_bins as u32,
        total_packed_entries: layout.total_packed_entries,
        in_bin_levels: ONION_IN_BIN_MERKLE_LEVELS as u16,
        tree_count: (INDEX_K + 1) as u32,
        index_tree_top_nodes: index_trees[0].top().len() as u32,
        chunk_tree_top_nodes: chunk_tree.top().len() as u32,
        tree_tops_file_bytes: files.tree_tops.len() as u64,
        roots_file_bytes: files.roots.len() as u64,
        super_root: files.super_root,
    })
}

fn require_empty_path(path: &Path, path_area: &[u8]) -> Result<(), PipelineError> {
    if path_area.iter().any(|&b| b != 0) {
        return Err(PipelineError::SchemaMismatch {
            path: path.to_path_buf(),
            reason: "has data where a DB V3 bin keeps its Merkle path: it is not a DB V3 file \
                     fresh from its build stage"
                .into(),
        });
    }
    Ok(())
}

/// Strictly verify a freshly built DB V3 Onion directory and recover its
/// query dimensions from the final files; no build log is trusted.
///
/// The directory must hold the raw DB V3 tables and none of the NTT-form
/// tables, DB V2 bin hashes or sibling rows. Every leaf is recomputed from
/// its payload, every in-bin path is compared with the tree those leaves
/// give, and the tree-tops, roots and super-root must be exactly the ones
/// that follow. The CHUNK cuckoo table must place every packed entry in its
/// three PBC groups at a bin one of its hash functions maps it to.
pub fn inspect_full_build_onion_layout_v3(
    dir: impl AsRef<Path>,
) -> Result<ExistingOnionLayoutV2, PipelineError> {
    let dir = dir.as_ref();
    for (kind, names) in [
        (
            "NTT-form",
            [
                ONION_SHARED_NTT_FILENAME,
                ONION_INDEX_ALL_FILENAME,
                ONION_MERKLE_SIB_INDEX_FILENAME,
                ONION_MERKLE_SIB_DATA_FILENAME,
            ],
        ),
        (
            "DB V2",
            [
                ONION_INDEX_BIN_HASHES_FILENAME,
                ONION_DATA_BIN_HASHES_FILENAME,
                ONION_MERKLE_SIB_ROWS_INDEX_FILENAME,
                ONION_MERKLE_SIB_ROWS_DATA_FILENAME,
            ],
        ),
    ] {
        for name in names {
            let path = dir.join(name);
            if path.exists() {
                return Err(invalid(format!(
                    "unexpected {kind} Onion artifact in raw DB V3 full-build output: {}",
                    path.display()
                )));
            }
        }
    }
    let packed_path = dir.join(ONION_PACKED_ENTRIES_FILENAME);
    let index_bins_path = dir.join(ONION_INDEX_BINS_FILENAME);
    for path in [&packed_path, &index_bins_path] {
        if !path.is_file() {
            return Err(invalid(format!(
                "missing required raw Onion artifact in full-build output: {}",
                path.display()
            )));
        }
    }
    let chunk_cuckoo_path = dir.join(ONION_CHUNK_CUCKOO_FILENAME);
    let layout = read_layout(
        &dir.join(ONION_INDEX_META_FILENAME),
        &chunk_cuckoo_path,
        &index_bins_path,
        &packed_path,
        None,
    )?;
    let entry_size = layout.entry_size;
    let payload = layout.payload;

    verify_chunk_placements(&chunk_cuckoo_path, &layout)?;

    let mut path = [0u8; ONION_MERKLE_PATH_BYTES];
    let mut index_trees = Vec::with_capacity(INDEX_K);
    {
        let slots_end = layout.index_slots * ONION_INDEX_SLOT_SIZE;
        let mut reader = BufReader::with_capacity(1024 * 1024, File::open(&index_bins_path)?);
        let mut group_bins = vec![0u8; layout.index_bins * entry_size];
        for group in 0..INDEX_K {
            reader.read_exact(&mut group_bins)?;
            let mut leaves = Vec::with_capacity(layout.index_bins);
            for (bin_index, bin) in group_bins.chunks_exact(entry_size).enumerate() {
                if bin[slots_end..payload].iter().any(|&b| b != 0) {
                    return Err(invalid(format!(
                        "index bin padding is not zero at group {group}, bin {bin_index}"
                    )));
                }
                leaves.push(index_leaf_hash(
                    group as u16,
                    bin_index as u32,
                    &bin[..payload],
                ));
            }
            let tree = Tree::build(leaves).expect("a group has bins");
            for (bin_index, bin) in group_bins.chunks_exact(entry_size).enumerate() {
                tree.write_path(bin_index, &mut path);
                if bin[payload..] != path {
                    return Err(invalid(format!(
                        "index in-bin Merkle path mismatch at group {group}, bin {bin_index}"
                    )));
                }
            }
            index_trees.push(tree);
        }
    }
    let chunk_tree = {
        let total = layout.total_packed_entries as usize;
        let mut reader = BufReader::with_capacity(1024 * 1024, File::open(&packed_path)?);
        let mut entry = vec![0u8; entry_size];
        let mut leaves = Vec::with_capacity(total);
        let mut stored_paths = Vec::with_capacity(total * ONION_MERKLE_PATH_BYTES);
        for entry_id in 0..layout.total_packed_entries {
            reader.read_exact(&mut entry)?;
            leaves.push(entry_leaf_hash(entry_id, &entry[..payload]));
            stored_paths.extend_from_slice(&entry[payload..]);
        }
        let tree = Tree::build(leaves).expect("at least one packed entry");
        for (entry_id, stored) in stored_paths
            .chunks_exact(ONION_MERKLE_PATH_BYTES)
            .enumerate()
        {
            tree.write_path(entry_id, &mut path);
            if stored != path {
                return Err(invalid(format!(
                    "packed entry in-bin Merkle path mismatch at entry {entry_id}"
                )));
            }
        }
        tree
    };

    let files = merkle_files(&index_trees, &chunk_tree);
    for (name, expected, what) in [
        (
            ONION_MERKLE_ROOTS_FILENAME,
            files.roots.as_slice(),
            "roots recomputed from actual tables",
        ),
        (
            ONION_MERKLE_ROOT_FILENAME,
            files.super_root.as_slice(),
            "ordered Onion roots",
        ),
        (
            ONION_MERKLE_TREE_TOPS_FILENAME,
            files.tree_tops.as_slice(),
            "tree-tops recomputed from actual tables",
        ),
    ] {
        let path = dir.join(name);
        if std::fs::read(&path)? != expected {
            return Err(invalid(format!("{} does not match {what}", path.display())));
        }
    }

    Ok(ExistingOnionLayoutV2 {
        total_packed_entries: layout.total_packed_entries,
        entry_size: entry_size as u32,
        index_bins_per_table: layout.index_bins as u32,
        chunk_bins_per_table: layout.chunk_bins as u32,
        index_master_seed: layout.index_master_seed,
        index_tag_seed: layout.index_tag_seed,
        chunk_master_seed: layout.chunk_master_seed,
        anchor_bytes: layout.anchor_bytes,
        onion_super_root: files.super_root,
    })
}

/// Every packed entry is in exactly its three PBC groups, each time at a bin
/// one of the group's six hash functions maps it to, and nothing else is in
/// the table.
fn verify_chunk_placements(path: &Path, layout: &Layout) -> Result<(), PipelineError> {
    let mut reader = BufReader::with_capacity(1024 * 1024, File::open(path)?);
    let mut header = vec![0u8; layout.chunk_header_size];
    reader.read_exact(&mut header)?;
    let total = layout.total_packed_entries;
    let mut placement_masks = vec![0u8; total as usize];
    let mut id_bytes = [0u8; 4];
    for group in 0..CHUNK_K {
        let mut keys = [0u64; ONION_DATA_CUCKOO_HASHES];
        for (hash_fn, key) in keys.iter_mut().enumerate() {
            *key = derive_cuckoo_key(layout.chunk_master_seed, group, hash_fn);
        }
        for bin in 0..layout.chunk_bins {
            reader.read_exact(&mut id_bytes)?;
            let entry_id = u32::from_le_bytes(id_bytes);
            if entry_id == EMPTY {
                continue;
            }
            let mask = placement_masks.get_mut(entry_id as usize).ok_or_else(|| {
                invalid(format!(
                    "chunk entry id {entry_id} is outside total_packed_entries {total}"
                ))
            })?;
            let assignment = derive_int_groups_3(entry_id, CHUNK_K)
                .iter()
                .position(|&expected_group| expected_group == group)
                .ok_or_else(|| {
                    invalid(format!(
                        "chunk entry id {entry_id} appears in unexpected group {group}"
                    ))
                })?;
            let assignment_bit = 1u8 << assignment;
            if *mask & assignment_bit != 0 {
                return Err(invalid(format!(
                    "chunk entry id {entry_id} is duplicated in group {group}"
                )));
            }
            if !keys
                .iter()
                .any(|&key| cuckoo_hash_int(entry_id, key, layout.chunk_bins) == bin)
            {
                return Err(invalid(format!(
                    "chunk entry id {entry_id} occupies impossible bin {bin} in group {group}"
                )));
            }
            *mask |= assignment_bit;
        }
    }
    if let Some((entry_id, mask)) = placement_masks
        .iter()
        .enumerate()
        .find(|(_, mask)| **mask != (1u8 << CHUNK_PBC_HASHES) - 1)
    {
        return Err(invalid(format!(
            "chunk entry id {entry_id} has incomplete deterministic placements (mask 0b{mask:03b})"
        )));
    }
    Ok(())
}

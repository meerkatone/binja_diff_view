use crate::similarity::SimilarityAnalyzer;
use crate::types::{
    is_generated_function_name, ContentMatch, FunctionInfo, MatchDetails, MatchType,
};
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use sha2::{Digest, Sha256};
use std::hash::{Hash, Hasher};

pub struct DiffAlgorithms;

/// Immutable features reused while a function participates in many candidate
/// comparisons. Compact sorted vectors replace per-function hash maps so
/// pairwise comparisons stream sequentially through L1 cache with zero hashing
/// and ~40-60% less retained memory.
pub(crate) struct FunctionFeatures {
    bb_mnemonic_counts: Vec<(u64, u32)>,
    instruction_content_counts: Vec<(u64, u32)>,
    /// Populated only when the function calls a non-generated internal
    /// CodeSymbolToken: holds instruction counts with internal call symbol
    /// operands normalized to `<address>`, avoiding false penalties when
    /// comparing a symbolized binary against a stripped binary.
    stripped_call_content_counts: Vec<(u64, u32)>,
    instruction_pairs: Vec<((u64, u64), u32)>,
    stripped_call_pairs: Vec<((u64, u64), u32)>,
    mnemonic_counts: Vec<(u64, u32)>,
    instruction_count: usize,
    pair_count: usize,
    topology_nodes_r0: Vec<(u64, u32)>,
    topology_nodes_r1: Vec<(u64, u32)>,
    topology_edges_r0: Vec<((u64, u64), u32)>,
    topology_edges_r1: Vec<((u64, u64), u32)>,
    cfg_node_count: usize,
    cfg_internal_edge_count: usize,
    has_any_edge: bool,
    constants: Vec<u64>,
    imported_callees: Vec<u64>,
    named_callees: Vec<u64>,
    strings: Vec<String>,
    exact_content_hash: u64,
    stripped_exact_content_hash: u64,
}

impl FunctionFeatures {
    pub(crate) fn retrieval_strings(&self) -> &[String] {
        &self.strings
    }

    pub(crate) fn constants(&self) -> &[u64] {
        &self.constants
    }

    pub(crate) fn mnemonic_counts(&self) -> &[(u64, u32)] {
        &self.mnemonic_counts
    }

    pub(crate) fn exact_content_hash(&self) -> u64 {
        self.exact_content_hash
    }

    pub(crate) fn stripped_exact_content_hash(&self) -> u64 {
        self.stripped_exact_content_hash
    }

    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        fn vec_bytes<T>(v: &Vec<T>) -> usize {
            v.capacity() * std::mem::size_of::<T>()
        }
        vec_bytes(&self.bb_mnemonic_counts)
            + vec_bytes(&self.instruction_content_counts)
            + vec_bytes(&self.stripped_call_content_counts)
            + vec_bytes(&self.instruction_pairs)
            + vec_bytes(&self.stripped_call_pairs)
            + vec_bytes(&self.mnemonic_counts)
            + vec_bytes(&self.topology_nodes_r0)
            + vec_bytes(&self.topology_nodes_r1)
            + vec_bytes(&self.topology_edges_r0)
            + vec_bytes(&self.topology_edges_r1)
            + vec_bytes(&self.constants)
            + vec_bytes(&self.imported_callees)
            + vec_bytes(&self.named_callees)
            + vec_bytes(&self.strings)
            + self.strings.iter().map(String::capacity).sum::<usize>()
    }

    fn structural_similarity(&self, other: &Self) -> f64 {
        let count_similarity = |a: usize, b: usize, empty_value: f64| {
            if a == 0 && b == 0 {
                empty_value
            } else if a == 0 || b == 0 {
                0.0
            } else {
                1.0 - (a as f64 - b as f64).abs() / a.max(b) as f64
            }
        };
        let counts = 0.6 * count_similarity(self.cfg_node_count, other.cfg_node_count, 1.0)
            + 0.4
                * count_similarity(
                    self.cfg_internal_edge_count,
                    other.cfg_internal_edge_count,
                    1.0,
                );
        let node_denom = self.cfg_node_count.max(other.cfg_node_count);
        let topo_r0 = sorted_histogram_overlap_with_total(
            &self.topology_nodes_r0,
            &other.topology_nodes_r0,
            node_denom,
        );
        let topo_r1 = sorted_histogram_overlap_with_total(
            &self.topology_nodes_r1,
            &other.topology_nodes_r1,
            node_denom,
        );
        // Blending 0-round local degree labels with 1-round WL labels preserves
        // discrimination against rewired graphs while avoiding the global
        // collapse that 2-round WL suffers when a patch inserts one guard block.
        0.5 * counts + 0.5 * (0.5 * topo_r0 + 0.5 * topo_r1)
    }

    fn edge_topology_similarity(&self, other: &Self) -> f64 {
        let edge_denom = self.cfg_internal_edge_count.max(other.cfg_internal_edge_count);
        let r0 = sorted_histogram_overlap_with_total(
            &self.topology_edges_r0,
            &other.topology_edges_r0,
            edge_denom,
        );
        let r1 = sorted_histogram_overlap_with_total(
            &self.topology_edges_r1,
            &other.topology_edges_r1,
            edge_denom,
        );
        0.5 * r0 + 0.5 * r1
    }
}

fn sorted_counts_from_vec<K: Ord>(mut items: Vec<K>) -> Vec<(K, u32)> {
    if items.is_empty() {
        return Vec::new();
    }
    items.sort_unstable();
    let mut out = Vec::with_capacity(items.len());
    let mut iter = items.into_iter();
    let mut current = iter.next().unwrap();
    let mut count = 1u32;
    for item in iter {
        if item == current {
            count = count.saturating_add(1);
        } else {
            out.push((current, count));
            current = item;
            count = 1;
        }
    }
    out.push((current, count));
    out.shrink_to_fit();
    out
}

fn sorted_histogram_overlap_with_total<K: Ord>(
    a: &[(K, u32)],
    b: &[(K, u32)],
    total: usize,
) -> f64 {
    if total == 0 || a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (mut i, mut j) = (0usize, 0usize);
    let mut overlap = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            std::cmp::Ordering::Equal => {
                overlap += a[i].1.min(b[j].1) as usize;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    overlap as f64 / total as f64
}

fn sorted_jaccard<K: Ord>(a: &[K], b: &[K]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (mut i, mut j) = (0usize, 0usize);
    let mut intersection = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                intersection += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - intersection;
    intersection as f64 / union as f64
}

type TopologyHistograms = (
    Vec<(u64, u32)>,
    Vec<(u64, u32)>,
    Vec<((u64, u64), u32)>,
    Vec<((u64, u64), u32)>,
    usize,
);

// Topological labels are independent of instruction text and address ordering.
// Histogram overlap is a structural proxy, not an established node mapping.
fn topology_histograms(func: &FunctionInfo) -> TopologyHistograms {
    let succ = internal_successors(func);
    let n = succ.len();
    let mut pred = vec![Vec::new(); n];
    let mut internal_edge_count = 0usize;
    for (a, bs) in succ.iter().enumerate() {
        internal_edge_count += bs.len();
        for &b in bs {
            pred[b].push(a);
        }
    }
    let labels_r0: Vec<u64> = (0..n)
        .map(|i| stable_hash(&(pred[i].len(), succ[i].len())))
        .collect();
    let mut labels_r1 = vec![0u64; n];
    let mut before = Vec::new();
    let mut after = Vec::new();
    for i in 0..n {
        before.clear();
        before.extend(pred[i].iter().map(|&j| labels_r0[j]));
        before.sort_unstable();
        after.clear();
        after.extend(succ[i].iter().map(|&j| labels_r0[j]));
        after.sort_unstable();
        labels_r1[i] = stable_hash(&(labels_r0[i], &before, &after));
    }
    let mut edges_r0 = Vec::with_capacity(internal_edge_count);
    let mut edges_r1 = Vec::with_capacity(internal_edge_count);
    for (a, bs) in succ.iter().enumerate() {
        for &b in bs {
            edges_r0.push((labels_r0[a], labels_r0[b]));
            edges_r1.push((labels_r1[a], labels_r1[b]));
        }
    }
    (
        sorted_counts_from_vec(labels_r0),
        sorted_counts_from_vec(labels_r1),
        sorted_counts_from_vec(edges_r0),
        sorted_counts_from_vec(edges_r1),
        internal_edge_count,
    )
}

/// Clamp a score to [0.0, 1.0] and replace NaN with 0.0.
#[inline]
fn sanitize_score(x: f64) -> f64 {
    if x.is_nan() {
        0.0
    } else {
        x.clamp(0.0, 1.0)
    }
}

/// Deterministic (unseeded) hash of any hashable value.
#[inline]
fn stable_hash<T: Hash>(value: &T) -> u64 {
    let mut hasher = FxHasher::default();
    value.hash(&mut hasher);
    hasher.finish()
}

fn normalized_mnemonic(mnemonic: &str) -> String {
    mnemonic.trim().to_ascii_lowercase()
}

fn has_generated_hex_name(name: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| {
        name.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    })
}

/// Binary Ninja renders unnamed code and data references as symbols whose
/// names contain their address. Treat only those generated forms as addresses;
/// imported, debug, and analyst-provided symbol names remain matching evidence.
fn is_generated_address_symbol(operand: &str, token_type: Option<u8>) -> bool {
    match token_type {
        // CodeSymbolToken
        Some(64) => has_generated_hex_name(
            operand,
            &["sub_", "fun_", "func_", "loc_", "nullsub_", "fcn."],
        ),
        // DataSymbolToken
        Some(65) => has_generated_hex_name(
            operand,
            &[
                "data_", "byte_", "word_", "dword_", "qword_", "oword_", "xmmword_", "ymmword_",
                "zmmword_", "unk_", "off_",
            ],
        ),
        _ => false,
    }
}

fn push_ascii_lowercase(out: &mut String, s: &str) {
    if s.bytes().all(|b| !b.is_ascii_uppercase()) {
        out.push_str(s);
    } else {
        out.reserve(s.len());
        for ch in s.chars() {
            out.push(ch.to_ascii_lowercase());
        }
    }
}

/// Normalize operands Binary Ninja explicitly classified as addresses without
/// guessing from magnitude. A large IntegerToken may be a security-relevant
/// bound or mask and therefore remains literal.
fn write_normalized_operand(out: &mut String, operand: &str, token_type: Option<u8>) {
    // BNInstructionTextTokenType values for PossibleAddressToken,
    // CodeRelativeAddressToken, and analysis-generated AddressDisplayToken.
    if matches!(token_type, Some(5 | 10 | 68)) {
        out.push_str("<address>");
        return;
    }
    let trimmed = operand.trim();
    let start = out.len();
    push_ascii_lowercase(out, trimmed);
    if is_generated_address_symbol(&out[start..], token_type) {
        out.truncate(start);
        out.push_str("<address>");
    }
}

fn write_normalized_instruction_content(
    out: &mut String,
    instruction: &crate::InstructionInfo,
    normalize_internal_code_symbols: bool,
) {
    out.clear();
    push_ascii_lowercase(out, instruction.mnemonic.trim());
    for (index, operand) in instruction.operands.iter().enumerate() {
        out.push('\u{1f}');
        let token_type = instruction.operand_types.get(index).copied();
        if normalize_internal_code_symbols && token_type == Some(64) {
            out.push_str("<address>");
        } else {
            write_normalized_operand(out, operand, token_type);
        }
    }
}

pub(crate) fn normalized_instruction_content(instruction: &crate::InstructionInfo) -> String {
    let mut key = String::with_capacity(instruction.mnemonic.len() + instruction.operands.len() * 8);
    write_normalized_instruction_content(&mut key, instruction, false);
    key
}

/// Like `normalized_instruction_content`, replacing contextual operands with
/// `"<context>"` without cloning the `InstructionInfo`.
pub(crate) fn normalized_instruction_content_with_context(
    instruction: &crate::InstructionInfo,
    is_contextual: impl Fn(usize) -> bool,
) -> String {
    let mut key = String::with_capacity(instruction.mnemonic.len() + instruction.operands.len() * 8);
    push_ascii_lowercase(&mut key, instruction.mnemonic.trim());
    for (index, operand) in instruction.operands.iter().enumerate() {
        key.push('\u{1f}');
        if is_contextual(index) {
            write_normalized_operand(
                &mut key,
                "<context>",
                instruction.operand_types.get(index).copied(),
            );
        } else {
            write_normalized_operand(
                &mut key,
                operand,
                instruction.operand_types.get(index).copied(),
            );
        }
    }
    key
}

fn raw_instruction_content(instruction: &crate::InstructionInfo) -> String {
    let mut key = normalized_mnemonic(&instruction.mnemonic);
    for operand in &instruction.operands {
        key.push('\u{1f}');
        key.push_str(
            &operand
                .split_whitespace()
                .collect::<String>()
                .to_ascii_lowercase(),
        );
    }
    key
}

fn internal_successors(func: &FunctionInfo) -> Vec<Vec<usize>> {
    let indices: FxHashMap<u64, usize> = func
        .basic_blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.address, index))
        .collect();
    func.basic_blocks
        .iter()
        .map(|block| {
            let mut successors: Vec<usize> = block
                .edges
                .iter()
                .filter_map(|target| indices.get(target).copied())
                .collect();
            successors.sort_unstable();
            successors
        })
        .collect()
}

/// Classify a matched pair independently of its pairing score. Incoming calls
/// are intentionally excluded: adding a call changes the caller, not the
/// callee's body. Outgoing-call count remains a conservative guard when a
/// rendered direct target is only available as a relocatable address.
pub fn classify_content_match(a: &FunctionInfo, b: &FunctionInfo) -> ContentMatch {
    let structure_equal =
        internal_successors(a) == internal_successors(b) && a.callees.len() == b.callees.len();
    if !structure_equal || a.basic_blocks.len() != b.basic_blocks.len() {
        return ContentMatch::Changed;
    }

    let same_sequence = |canonical: bool| {
        a.basic_blocks
            .iter()
            .zip(&b.basic_blocks)
            .all(|(left, right)| {
                left.instructions.len() == right.instructions.len()
                    && left.instructions.iter().zip(&right.instructions).all(
                        |(instruction_a, instruction_b)| {
                            if canonical {
                                normalized_instruction_content(instruction_a)
                                    == normalized_instruction_content(instruction_b)
                            } else {
                                raw_instruction_content(instruction_a)
                                    == raw_instruction_content(instruction_b)
                            }
                        },
                    )
            })
    };

    if same_sequence(false) {
        ContentMatch::Exact
    } else if same_sequence(true) {
        ContentMatch::Cosmetic
    } else {
        ContentMatch::Changed
    }
}

fn name_counts(functions: &[FunctionInfo]) -> FxHashMap<&str, usize> {
    let mut counts = FxHashMap::default();
    for function in functions {
        *counts.entry(function.name.as_str()).or_insert(0) += 1;
    }
    counts
}

/// Function renames implied by accepted matches, keyed by the A-side name.
/// When only one build is symbolized, or an analyst renamed a function on one
/// side, every call to it differs only in the callee's rendered symbol. Only
/// names unique on their own side are mapped, so a rename cannot be applied to
/// the wrong function.
pub(crate) fn callee_rename_map(
    matches: &[crate::FunctionMatch],
    functions_a: &[FunctionInfo],
    functions_b: &[FunctionInfo],
) -> FxHashMap<String, String> {
    let (counts_a, counts_b) = (name_counts(functions_a), name_counts(functions_b));
    matches
        .iter()
        .filter(|matched| {
            let (a, b) = (&matched.function_a.name, &matched.function_b.name);
            !a.is_empty()
                && !b.is_empty()
                && a != b
                && counts_a.get(a.as_str()) == Some(&1)
                && counts_b.get(b.as_str()) == Some(&1)
        })
        .map(|matched| {
            (
                matched.function_a.name.clone(),
                matched.function_b.name.clone(),
            )
        })
        .collect()
}

/// Rewrite A-side call-target symbols through `renames`, so a callee rename
/// is not mistaken for a changed call. Only CodeSymbolToken operands change;
/// data symbols and imports keep their own identities.
pub(crate) fn with_renamed_callees<'a>(
    function: &'a FunctionInfo,
    renames: &FxHashMap<String, String>,
) -> std::borrow::Cow<'a, FunctionInfo> {
    const CODE_SYMBOL_TOKEN: u8 = 64;
    let renamed = |instruction: &crate::InstructionInfo| {
        instruction
            .operands
            .iter()
            .zip(&instruction.operand_types)
            .any(|(operand, kind)| *kind == CODE_SYMBOL_TOKEN && renames.contains_key(operand))
    };
    let affected = function.instructions.iter().any(renamed)
        || function
            .basic_blocks
            .iter()
            .any(|block| block.instructions.iter().any(renamed));
    if renames.is_empty() || !affected {
        return std::borrow::Cow::Borrowed(function);
    }
    let rewrite = |instruction: &mut crate::InstructionInfo| {
        for (operand, kind) in instruction
            .operands
            .iter_mut()
            .zip(&instruction.operand_types)
        {
            if *kind == CODE_SYMBOL_TOKEN {
                if let Some(target) = renames.get(operand.as_str()) {
                    *operand = target.clone();
                }
            }
        }
    };
    let mut translated = function.clone();
    for instruction in translated.instructions.iter_mut().chain(
        translated
            .basic_blocks
            .iter_mut()
            .flat_map(|block| block.instructions.iter_mut()),
    ) {
        rewrite(instruction);
    }
    std::borrow::Cow::Owned(translated)
}

/// Names of accepted matches that kept the same unique name on both sides.
pub(crate) fn unchanged_callee_names(
    matches: &[crate::FunctionMatch],
    functions_a: &[FunctionInfo],
    functions_b: &[FunctionInfo],
) -> FxHashSet<String> {
    let (counts_a, counts_b) = (name_counts(functions_a), name_counts(functions_b));
    matches
        .iter()
        .filter(|matched| {
            let name = &matched.function_a.name;
            !name.is_empty()
                && *name == matched.function_b.name
                && counts_a.get(name.as_str()) == Some(&1)
                && counts_b.get(name.as_str()) == Some(&1)
        })
        .map(|matched| matched.function_a.name.clone())
        .collect()
}

/// For two bodies already aligned instruction-for-instruction, report a call
/// whose target symbol does not correspond through the accepted matches.
/// Generated names such as `sub_1000` normalize to `<address>` for matching,
/// so in stripped builds a patch that redirects a call from one matched
/// function to another would otherwise compare equal.
pub(crate) fn has_retargeted_call(
    a: &FunctionInfo,
    b: &FunctionInfo,
    renames: &FxHashMap<String, String>,
    unchanged: &FxHashSet<String>,
) -> bool {
    const CODE_SYMBOL_TOKEN: u8 = 64;
    let expected = |name: &str| -> Option<&str> {
        renames
            .get(name)
            .map(String::as_str)
            .or_else(|| unchanged.get(name).map(String::as_str))
    };
    a.basic_blocks
        .iter()
        .zip(&b.basic_blocks)
        .flat_map(|(left, right)| left.instructions.iter().zip(&right.instructions))
        .any(|(left, right)| {
            left.operands
                .iter()
                .zip(&left.operand_types)
                .zip(right.operands.iter().zip(&right.operand_types))
                .any(|((operand_a, kind_a), (operand_b, kind_b))| {
                    *kind_a == CODE_SYMBOL_TOKEN
                        && *kind_b == CODE_SYMBOL_TOKEN
                        && expected(operand_a).is_some_and(|target| target != operand_b)
                })
        })
}

/// True for call-like mnemonics across common architectures (case-insensitive).
pub(crate) fn is_call_mnemonic(m: &str) -> bool {
    let m = m.trim();
    m.eq_ignore_ascii_case("call")
        || m.eq_ignore_ascii_case("callq")
        || m.eq_ignore_ascii_case("calll")
        || m.eq_ignore_ascii_case("bl")
        || m.eq_ignore_ascii_case("blx")
        || m.eq_ignore_ascii_case("blr")
        || m.eq_ignore_ascii_case("blraa")
        || m.eq_ignore_ascii_case("blrab")
        || m.eq_ignore_ascii_case("blraaz")
        || m.eq_ignore_ascii_case("blrabz")
        || m.eq_ignore_ascii_case("jal")
        || m.eq_ignore_ascii_case("jalr")
}

/// True for return-like mnemonics across common architectures (case-insensitive).
fn is_return_mnemonic(m: &str) -> bool {
    let m = m.trim();
    (m.len() >= 3 && m.as_bytes()[..3].eq_ignore_ascii_case(b"ret"))
        || m.eq_ignore_ascii_case("bx lr")
        || m.eq_ignore_ascii_case("jr ra")
}

fn is_informative_name(name: &str) -> bool {
    !is_generated_function_name(name)
}

impl DiffAlgorithms {
    pub(crate) fn function_features(func: &FunctionInfo) -> FunctionFeatures {
        let mut bb_hashes = Vec::with_capacity(func.basic_blocks.len());
        let mut constants = Vec::new();
        let mut imported_callees = Vec::new();
        let mut named_callees = Vec::new();
        let mut strings: Vec<String> = func.strings.clone();

        let mut has_any_edge = false;
        for block in &func.basic_blocks {
            if !block.edges.is_empty() {
                has_any_edge = true;
            }
            bb_hashes.push(stable_hash(&block.mnemonic_hash));
        }

        let instr_len = func.instructions.len();
        let mut instruction_sequence = Vec::with_capacity(instr_len);
        let mut mnemonic_hashes = Vec::with_capacity(instr_len);
        let mut stripped_sequence = Vec::new();
        let mut has_internal_named_call = false;
        let mut normalized_buf = String::with_capacity(64);
        let mut stripped_buf = String::with_capacity(64);
        let mut mnemonic_buf = String::with_capacity(16);
        let mut exact_hasher = FxHasher::default();
        let mut stripped_exact_hasher = FxHasher::default();

        for (idx, instruction) in func.instructions.iter().enumerate() {
            mnemonic_buf.clear();
            push_ascii_lowercase(&mut mnemonic_buf, instruction.mnemonic.trim());
            mnemonic_hashes.push(stable_hash(&mnemonic_buf));

            write_normalized_instruction_content(&mut normalized_buf, instruction, false);
            let instr_hash = stable_hash(&normalized_buf);
            instruction_sequence.push(instr_hash);
            exact_hasher.write(normalized_buf.as_bytes());
            exact_hasher.write_u8(0xfe);

            let is_call = is_call_mnemonic(&mnemonic_buf);
            let has_internal_code_sym = instruction
                .operands
                .iter()
                .enumerate()
                .any(|(i, op)| {
                    instruction.operand_types.get(i).copied() == Some(64)
                        && !is_generated_address_symbol(&op.trim().to_ascii_lowercase(), Some(64))
                });
            if has_internal_code_sym {
                if !has_internal_named_call {
                    has_internal_named_call = true;
                    stripped_sequence.reserve(instr_len);
                    stripped_sequence.extend_from_slice(&instruction_sequence[..idx]);
                }
                write_normalized_instruction_content(&mut stripped_buf, instruction, true);
                let stripped_hash = stable_hash(&stripped_buf);
                stripped_sequence.push(stripped_hash);
                stripped_exact_hasher.write(stripped_buf.as_bytes());
                stripped_exact_hasher.write_u8(0xfe);
            } else {
                if has_internal_named_call {
                    stripped_sequence.push(instr_hash);
                }
                stripped_exact_hasher.write(normalized_buf.as_bytes());
                stripped_exact_hasher.write_u8(0xfe);
            }

            for (index, operand) in instruction.operands.iter().enumerate() {
                let token_type = instruction.operand_types.get(index).copied();
                // Capture non-generated named/imported call targets as a strong
                // cross-build identity signal, keeping imports separate so
                // symbolized-vs-stripped diffs never penalize stripped internals.
                if is_call {
                    let trimmed = operand.trim();
                    let is_named_target = match token_type {
                        Some(64 | 67) => !is_generated_function_name(trimmed),
                        None => {
                            !trimmed.is_empty()
                                && !trimmed.starts_with("0x")
                                && !trimmed.starts_with('#')
                                && !is_generated_function_name(trimmed)
                                && trimmed.bytes().any(|b| b.is_ascii_alphabetic())
                        }
                        _ => false,
                    };
                    if is_named_target {
                        let canonical = trimmed.strip_prefix('_').unwrap_or(trimmed);
                        let h = stable_hash(&canonical.to_ascii_lowercase());
                        named_callees.push(h);
                        if token_type == Some(67) {
                            imported_callees.push(h);
                        }
                    }
                }
                let raw = operand.trim_start_matches('#');
                let value = if let Some(hex) = raw.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16).ok()
                } else {
                    raw.parse::<i64>().ok().map(|value| value.unsigned_abs())
                };
                if let Some(value) = value {
                    // Explicit IntegerToken preserves large magic constants,
                    // masks, and status codes; untyped operands stay bounded
                    // below 0x10000 to avoid relocated addresses. Exclude 0/1.
                    let is_meaningful = match token_type {
                        Some(4) => value >= 2,
                        Some(5 | 10 | 68) => false,
                        _ => (2..0x10000).contains(&value),
                    };
                    if is_meaningful {
                        constants.push(value);
                    }
                }
                if operand.starts_with('"') && operand.ends_with('"') {
                    strings.push(operand.clone());
                }
            }
        }

        let pair_count = instruction_sequence.len().saturating_sub(1);
        let mut pair_vec = Vec::with_capacity(pair_count);
        for pair in instruction_sequence.windows(2) {
            pair_vec.push((pair[0], pair[1]));
        }
        let instruction_pairs = sorted_counts_from_vec(pair_vec);
        let instruction_content_counts = sorted_counts_from_vec(instruction_sequence);

        let (stripped_call_content_counts, stripped_call_pairs) = if has_internal_named_call {
            let mut sp_pairs = Vec::with_capacity(pair_count);
            for pair in stripped_sequence.windows(2) {
                sp_pairs.push((pair[0], pair[1]));
            }
            (
                sorted_counts_from_vec(stripped_sequence),
                sorted_counts_from_vec(sp_pairs),
            )
        } else {
            (Vec::new(), Vec::new())
        };

        let bb_mnemonic_counts = sorted_counts_from_vec(bb_hashes);
        let mnemonic_counts = sorted_counts_from_vec(mnemonic_hashes);
        constants.sort_unstable();
        constants.dedup();
        constants.shrink_to_fit();
        imported_callees.sort_unstable();
        imported_callees.dedup();
        imported_callees.shrink_to_fit();
        named_callees.sort_unstable();
        named_callees.dedup();
        named_callees.shrink_to_fit();
        strings.sort_unstable();
        strings.dedup();
        strings.shrink_to_fit();

        let (
            topology_nodes_r0,
            topology_nodes_r1,
            topology_edges_r0,
            topology_edges_r1,
            cfg_internal_edge_count,
        ) = topology_histograms(func);

        FunctionFeatures {
            bb_mnemonic_counts,
            instruction_content_counts,
            stripped_call_content_counts,
            instruction_pairs,
            stripped_call_pairs,
            mnemonic_counts,
            instruction_count: instr_len,
            pair_count,
            topology_nodes_r0,
            topology_nodes_r1,
            topology_edges_r0,
            topology_edges_r1,
            cfg_node_count: func.basic_blocks.len(),
            cfg_internal_edge_count,
            has_any_edge,
            constants,
            imported_callees,
            named_callees,
            strings,
            exact_content_hash: exact_hasher.finish(),
            stripped_exact_content_hash: stripped_exact_hasher.finish(),
        }
    }

    /// Calculate similarity between two functions using multiple metrics
    /// and return both the weighted score and detailed per-metric breakdown.
    pub fn compute_match_details(
        func_a: &FunctionInfo,
        func_b: &FunctionInfo,
    ) -> (f64, MatchDetails) {
        let features_a = Self::function_features(func_a);
        let features_b = Self::function_features(func_b);
        Self::compute_match_details_with_features(func_a, func_b, &features_a, &features_b)
    }

    pub(crate) fn compute_match_details_with_features(
        func_a: &FunctionInfo,
        func_b: &FunctionInfo,
        features_a: &FunctionFeatures,
        features_b: &FunctionFeatures,
    ) -> (f64, MatchDetails) {
        Self::compute_match_details_with_options(func_a, func_b, features_a, features_b, false)
    }

    pub(crate) fn compute_match_details_with_options(
        func_a: &FunctionInfo,
        func_b: &FunctionInfo,
        features_a: &FunctionFeatures,
        features_b: &FunctionFeatures,
        ignore_internal_call_symbols: bool,
    ) -> (f64, MatchDetails) {
        let cfg_similarity = sanitize_score(
            if !func_a.cfg_hash.is_empty() && func_a.cfg_hash == func_b.cfg_hash {
                1.0
            } else {
                features_a.structural_similarity(features_b)
            },
        );
        let multiset_similarity =
            |a: &[(u64, u32)], b: &[(u64, u32)], count_a: usize, count_b: usize| {
                if count_a == 0 && count_b == 0 {
                    return 1.0;
                }
                if count_a == 0 || count_b == 0 {
                    return 0.0;
                }
                sorted_histogram_overlap_with_total(a, b, count_a.max(count_b))
            };
        let bb_similarity = sanitize_score(multiset_similarity(
            &features_a.bb_mnemonic_counts,
            &features_b.bb_mnemonic_counts,
            func_a.basic_blocks.len(),
            func_b.basic_blocks.len(),
        ));
        let (instr_counts_a, instr_pairs_a) =
            if ignore_internal_call_symbols && !features_a.stripped_call_content_counts.is_empty() {
                (
                    &features_a.stripped_call_content_counts,
                    &features_a.stripped_call_pairs,
                )
            } else {
                (
                    &features_a.instruction_content_counts,
                    &features_a.instruction_pairs,
                )
            };
        let (instr_counts_b, instr_pairs_b) =
            if ignore_internal_call_symbols && !features_b.stripped_call_content_counts.is_empty() {
                (
                    &features_b.stripped_call_content_counts,
                    &features_b.stripped_call_pairs,
                )
            } else {
                (
                    &features_b.instruction_content_counts,
                    &features_b.instruction_pairs,
                )
            };
        let instruction_multiset = sanitize_score(multiset_similarity(
            instr_counts_a,
            instr_counts_b,
            features_a.instruction_count,
            features_b.instruction_count,
        ));
        // Adjacent normalized instruction pairs retain operand order without
        // running a quadratic alignment for every retrieval candidate.
        let pair_denom = features_a.pair_count.max(features_b.pair_count);
        let instruction_similarity = if pair_denom > 0 {
            let pair_overlap =
                sorted_histogram_overlap_with_total(instr_pairs_a, instr_pairs_b, pair_denom);
            0.5 * instruction_multiset + 0.5 * pair_overlap
        } else {
            instruction_multiset
        };
        let edge_similarity =
            sanitize_score(features_a.edge_topology_similarity(features_b));
        let name_similarity =
            if is_informative_name(&func_a.name) && is_informative_name(&func_b.name) {
                sanitize_score(SimilarityAnalyzer::normalized_edit_distance(
                    &func_a.name,
                    &func_b.name,
                ))
            } else {
                0.0
            };
        let has_callees = !func_a.callees.is_empty() || !func_b.callees.is_empty();
        let (callees_a, callees_b) = if ignore_internal_call_symbols {
            (&features_a.imported_callees, &features_b.imported_callees)
        } else {
            (&features_a.named_callees, &features_b.named_callees)
        };
        let has_named_callees = !callees_a.is_empty() || !callees_b.is_empty();
        let call_similarity = sanitize_score(match (has_callees, has_named_callees) {
            (true, true) => {
                0.4 * SimilarityAnalyzer::function_call_similarity(func_a, func_b)
                    + 0.6 * sorted_jaccard(callees_a, callees_b)
            }
            (true, false) => SimilarityAnalyzer::function_call_similarity(func_a, func_b),
            (false, true) => sorted_jaccard(callees_a, callees_b),
            (false, false) => 0.0,
        });

        // Missing features are not positive evidence and must not silently
        // award points. Re-normalize over only the metrics that carry signal.
        let mut weighted_sum = 0.0;
        let mut total_weight = 0.0;
        if !func_a.basic_blocks.is_empty() || !func_b.basic_blocks.is_empty() {
            weighted_sum += cfg_similarity * 0.25;
            total_weight += 0.25;
        }
        if has_callees || has_named_callees {
            weighted_sum += call_similarity * 0.15;
            total_weight += 0.15;
        }
        if !func_a.basic_blocks.is_empty() || !func_b.basic_blocks.is_empty() {
            weighted_sum += bb_similarity * 0.15;
            total_weight += 0.15;
        }
        if !func_a.instructions.is_empty() || !func_b.instructions.is_empty() {
            weighted_sum += instruction_similarity * 0.30;
            total_weight += 0.30;
        }
        // Names help generate and validate pairings, but they are not part of
        // body similarity. An exact body that was renamed must remain exact.
        if features_a.has_any_edge || features_b.has_any_edge {
            weighted_sum += edge_similarity * 0.15;
            total_weight += 0.15;
        }
        let weighted_similarity = if total_weight > 0.0 {
            sanitize_score(weighted_sum / total_weight)
        } else {
            0.0
        };

        let details = MatchDetails {
            neighbor_support: 0,
            neighbor_contradictions: 0,
            binding_anchor: false,
            cfg_similarity,
            bb_similarity,
            instruction_similarity,
            edge_similarity,
            name_similarity,
            call_similarity,
        };

        (weighted_similarity, details)
    }

    pub(crate) fn instruction_content_overlap(a: &FunctionFeatures, b: &FunctionFeatures) -> f64 {
        Self::instruction_content_overlap_with_options(a, b, false)
    }

    pub(crate) fn instruction_content_overlap_with_options(
        a: &FunctionFeatures,
        b: &FunctionFeatures,
        ignore_internal_call_symbols: bool,
    ) -> f64 {
        let count = a.instruction_count.max(b.instruction_count);
        let left = if ignore_internal_call_symbols && !a.stripped_call_content_counts.is_empty() {
            &a.stripped_call_content_counts
        } else {
            &a.instruction_content_counts
        };
        let right = if ignore_internal_call_symbols && !b.stripped_call_content_counts.is_empty() {
            &b.stripped_call_content_counts
        } else {
            &b.instruction_content_counts
        };
        sorted_histogram_overlap_with_total(left, right, count)
    }

    /// Register- and operand-independent mnemonic multiset overlap.
    pub(crate) fn mnemonic_overlap(a: &FunctionFeatures, b: &FunctionFeatures) -> f64 {
        sorted_histogram_overlap_with_total(
            &a.mnemonic_counts,
            &b.mnemonic_counts,
            a.instruction_count.max(b.instruction_count),
        )
    }

    pub(crate) fn string_overlap(a: &FunctionFeatures, b: &FunctionFeatures) -> f64 {
        sorted_jaccard(&a.strings, &b.strings)
    }

    pub(crate) fn constant_overlap(a: &FunctionFeatures, b: &FunctionFeatures) -> f64 {
        sorted_jaccard(&a.constants, &b.constants)
    }

    pub(crate) fn retrieval_similarity(
        a: &FunctionFeatures,
        b: &FunctionFeatures,
        ignore_internal_call_symbols: bool,
    ) -> f64 {
        let callees = if ignore_internal_call_symbols {
            sorted_jaccard(&a.imported_callees, &b.imported_callees)
        } else {
            sorted_jaccard(&a.named_callees, &b.named_callees)
        };
        Self::instruction_content_overlap_with_options(a, b, ignore_internal_call_symbols)
            + 0.5 * Self::mnemonic_overlap(a, b)
            + sorted_jaccard(&a.constants, &b.constants)
            + callees
            + sorted_jaccard(&a.strings, &b.strings)
    }

    /// Compute comprehensive similarity, returning `None` early without running
    /// the quadratic instruction-sequence DP if the exact upper bound cannot
    /// reach `min_comprehensive`.
    pub(crate) fn comprehensive_similarity_bounded(
        func_a: &FunctionInfo,
        func_b: &FunctionInfo,
        features_a: &FunctionFeatures,
        features_b: &FunctionFeatures,
        min_comprehensive: f64,
        ignore_internal_call_symbols: bool,
    ) -> Option<f64> {
        let mut weighted = features_a.structural_similarity(features_b) * 0.3;
        let mut total = 0.3;
        let has_callees = !func_a.callees.is_empty() || !func_b.callees.is_empty();
        let (callees_a, callees_b) = if ignore_internal_call_symbols {
            (&features_a.imported_callees, &features_b.imported_callees)
        } else {
            (&features_a.named_callees, &features_b.named_callees)
        };
        let has_named_callees = !callees_a.is_empty() || !callees_b.is_empty();
        if has_callees || has_named_callees {
            let call_sim = match (has_callees, has_named_callees) {
                (true, true) => {
                    0.4 * SimilarityAnalyzer::function_call_similarity(func_a, func_b)
                        + 0.6 * sorted_jaccard(callees_a, callees_b)
                }
                (true, false) => SimilarityAnalyzer::function_call_similarity(func_a, func_b),
                (false, true) => sorted_jaccard(callees_a, callees_b),
                (false, false) => 0.0,
            };
            weighted += call_sim * 0.2;
            total += 0.2;
        }
        if !features_a.constants.is_empty() || !features_b.constants.is_empty() {
            weighted += sorted_jaccard(&features_a.constants, &features_b.constants) * 0.2;
            total += 0.2;
        }
        if !features_a.strings.is_empty() || !features_b.strings.is_empty() {
            weighted += sorted_jaccard(&features_a.strings, &features_b.strings) * 0.1;
            total += 0.1;
        }
        let has_instructions = !func_a.instructions.is_empty() || !func_b.instructions.is_empty();
        if has_instructions {
            let total_with_seq = total + 0.2;
            // Tight exact upper bound before running O(n*m) sequence edit distance:
            // sequence similarity (1 - edit_dist / max_len) cannot exceed the
            // multiset overlap of mnemonics (nor min_len / max_len).
            let seq_upper = Self::mnemonic_overlap(features_a, features_b);
            if (weighted + 0.2 * seq_upper) / total_with_seq < min_comprehensive {
                return None;
            }
            weighted += SimilarityAnalyzer::instruction_sequence_similarity(
                &func_a.instructions,
                &func_b.instructions,
            ) * 0.2;
            total = total_with_seq;
        }
        let score = if total > 0.0 { weighted / total } else { 0.0 };
        (score >= min_comprehensive).then_some(score)
    }

    /// Calculate similarity between two functions (returns scalar only).
    pub fn calculate_function_similarity(func_a: &FunctionInfo, func_b: &FunctionInfo) -> f64 {
        let (similarity, _) = Self::compute_match_details(func_a, func_b);
        similarity
    }

    /// Score evidence that helps choose the correct counterpart without
    /// changing the reported body similarity. Meaningful names are useful for
    /// resolving ambiguous equal-body candidates; generated names carry no
    /// weight.
    pub(crate) fn pairing_score(
        func_a: &FunctionInfo,
        func_b: &FunctionInfo,
        similarity: f64,
        details: &MatchDetails,
    ) -> f64 {
        if is_informative_name(&func_a.name) && is_informative_name(&func_b.name) {
            sanitize_score(0.90 * similarity + 0.10 * details.name_similarity)
        } else {
            sanitize_score(similarity)
        }
    }

    /// Native confidence is determined by the algorithm that produced the
    /// match. Lower-confidence phases blend in the computed similarity so weak
    /// matches stay distinguishable. These values are not BinDiff confidence.
    pub fn confidence_for_match(match_type: &MatchType, similarity: f64) -> f64 {
        let s = sanitize_score(similarity);
        match match_type {
            MatchType::Exact => 1.0,
            MatchType::Name => 0.90 + 0.10 * s,
            MatchType::MdIndex => 0.80 + 0.10 * s,
            // The old 0.75 + 0.10*s calibration rounded almost every strong
            // SmallPrimes match to 85.0%, which made the score look hard-coded.
            // Keep the method below exact/name evidence while allowing the
            // candidate's measured similarity to affect the displayed result.
            MatchType::SmallPrimes => 0.45 + 0.45 * s,
            MatchType::Structural => 0.70 + 0.15 * s,
            MatchType::CallGraph => 0.50 + 0.35 * s,
            MatchType::Heuristic => 0.35 + 0.45 * s,
            MatchType::Manual => 1.0,
        }
    }

    /// Native Weisfeiler-Lehman-style labeled CFG hash. Blocks are labeled by structural category (out-degree
    /// class, contains-call, ends-in-return), then labels are refined for a
    /// few rounds with sorted neighbor labels. The final hash depends only on
    /// graph shape and block categories — not on addresses, block sizes,
    /// registers, or immediates.
    pub fn calculate_wl_cfg_hash(func: &FunctionInfo) -> String {
        let n = func.basic_blocks.len();
        if n == 0 {
            return "empty".to_string();
        }

        let mut addr_to_idx: FxHashMap<u64, usize> = FxHashMap::default();
        for (i, bb) in func.basic_blocks.iter().enumerate() {
            addr_to_idx.entry(bb.address).or_insert(i);
        }

        let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, bb) in func.basic_blocks.iter().enumerate() {
            for target in &bb.edges {
                if let Some(&j) = addr_to_idx.get(target) {
                    succs[i].push(j);
                    preds[j].push(i);
                }
            }
        }

        // Initial labels: out-degree class (0/1/2/many), has-call, ends-in-return.
        let mut labels: Vec<u64> = func
            .basic_blocks
            .iter()
            .enumerate()
            .map(|(i, bb)| {
                let degree_class = succs[i].len().min(3) as u64;
                let has_call = bb
                    .instructions
                    .iter()
                    .any(|ins| is_call_mnemonic(&ins.mnemonic));
                let has_ret = bb
                    .instructions
                    .last()
                    .is_some_and(|ins| is_return_mnemonic(&ins.mnemonic));
                stable_hash(&(degree_class, has_call, has_ret))
            })
            .collect();

        // WL refinement: each round, relabel with own label + sorted neighbor labels.
        let mut next = vec![0u64; n];
        let mut s = Vec::new();
        let mut p = Vec::new();
        for _ in 0..3 {
            for i in 0..n {
                s.clear();
                s.extend(succs[i].iter().map(|&j| labels[j]));
                s.sort_unstable();
                p.clear();
                p.extend(preds[i].iter().map(|&j| labels[j]));
                p.sort_unstable();
                next[i] = stable_hash(&(labels[i], &s, &p));
            }
            std::mem::swap(&mut labels, &mut next);
        }

        labels.sort_unstable();
        let mut hasher = Sha256::new();
        for label in &labels {
            hasher.update(label.to_le_bytes());
        }
        hex::encode(&hasher.finalize()[..8])
    }

    /// Native MD-inspired, position-independent topological fingerprint. This
    /// is neither BinDiff's graph MD attributes nor Diaphora's MD index. For
    /// each CFG edge, embed (entry BFS depth of source, in/out degrees of both
    /// endpoints) with distinct irrational multipliers and sum
    /// 1/sqrt(embedding). Robust to instruction-level changes; discriminates on
    /// structure.
    pub fn calculate_md_index(func: &FunctionInfo) -> String {
        let n = func.basic_blocks.len();
        if n == 0 {
            // Degenerate: address-salted so these never bucket together.
            return format!("md:empty:{:x}", func.address);
        }

        let mut addr_to_idx: FxHashMap<u64, usize> = FxHashMap::default();
        for (i, bb) in func.basic_blocks.iter().enumerate() {
            addr_to_idx.entry(bb.address).or_insert(i);
        }

        let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut in_deg = vec![0usize; n];
        for (i, bb) in func.basic_blocks.iter().enumerate() {
            for &target in &bb.edges {
                if let Some(&j) = addr_to_idx.get(&target) {
                    succs[i].push(j);
                    in_deg[j] += 1;
                }
            }
            succs[i].sort_unstable();
        }

        // Shortest-path levels from the actual entry are independent of DFS
        // tie-breaking, block vector order, and successor addresses. Missing
        // entry/disconnected components retain a common unreachable level.
        let mut order = vec![n; n];
        let mut queue = std::collections::VecDeque::new();
        if let Some(&entry) = addr_to_idx.get(&func.address) {
            order[entry] = 0;
            queue.push_back(entry);
        } else {
            for (i, &degree) in in_deg.iter().enumerate() {
                if degree == 0 {
                    order[i] = 0;
                    queue.push_back(i);
                }
            }
        }
        while let Some(node) = queue.pop_front() {
            for &next in &succs[node] {
                if order[next] == n {
                    order[next] = order[node] + 1;
                    queue.push_back(next);
                }
            }
        }

        let sqrt2 = 2.0_f64.sqrt();
        let sqrt3 = 3.0_f64.sqrt();
        let sqrt5 = 5.0_f64.sqrt();
        let sqrt7 = 7.0_f64.sqrt();
        let sqrt11 = 11.0_f64.sqrt();

        let mut contributions = Vec::new();
        for (src, targets) in succs.iter().enumerate() {
            for &dst in targets {
                let embedding = sqrt2 * (order[src] + 1) as f64
                    + sqrt3 * succs[src].len() as f64
                    + sqrt5 * in_deg[src] as f64
                    + sqrt7 * succs[dst].len() as f64
                    + sqrt11 * in_deg[dst] as f64;
                if embedding > 0.0 {
                    contributions.push(1.0 / embedding.sqrt());
                }
            }
        }

        contributions.sort_by(f64::total_cmp);
        let md_index: f64 = contributions.iter().sum();
        if md_index == 0.0 {
            // No CFG edges (single-block function): the topological
            // fingerprint carries no information, so salt with the address
            // to keep unrelated leaf functions out of one giant bucket.
            return format!("md:leaf:{:x}", func.address);
        }

        // Fixed precision so float noise can't split buckets.
        format!("md:{:.8}", md_index)
    }

    /// Build a fast mnemonic-hash -> prime table from precomputed feature histograms.
    /// Operates over unique mnemonic hashes (O(functions * unique_mnemonics)) with
    /// zero String allocations.
    pub(crate) fn build_mnemonic_prime_table_from_features(
        features_a: &[FunctionFeatures],
        features_b: &[FunctionFeatures],
    ) -> FxHashMap<u64, u64> {
        let mut mnemonics: FxHashSet<u64> = FxHashSet::default();
        for f in features_a.iter().chain(features_b.iter()) {
            for &(mhash, _) in f.mnemonic_counts() {
                mnemonics.insert(mhash);
            }
        }
        let mut sorted: Vec<u64> = mnemonics.into_iter().collect();
        sorted.sort_unstable();
        let primes = Self::first_n_primes(sorted.len());
        sorted.into_iter().zip(primes).collect()
    }

    pub(crate) fn calculate_small_primes_from_features(
        features: &FunctionFeatures,
        prime_table: &FxHashMap<u64, u64>,
    ) -> u64 {
        const MODULUS: u128 = (1u128 << 61) - 1;
        fn pow_mod(mut base: u128, mut exp: u32) -> u128 {
            let mut acc = 1u128;
            while exp > 0 {
                if exp & 1 != 0 {
                    acc = (acc * base) % MODULUS;
                }
                exp >>= 1;
                if exp > 0 {
                    base = (base * base) % MODULUS;
                }
            }
            acc
        }
        let mut product = 1u128;
        for &(mhash, count) in features.mnemonic_counts() {
            if let Some(&prime) = prime_table.get(&mhash) {
                product = (product * pow_mod(prime as u128, count)) % MODULUS;
            }
        }
        product as u64
    }

    /// Build a stable mnemonic -> prime table shared by both binaries:
    /// sorted unique mnemonics are assigned consecutive primes, so the same
    /// mnemonic always maps to the same prime on both sides of the diff.
    pub fn build_mnemonic_prime_table(
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
    ) -> FxHashMap<String, u64> {
        let mut mnemonics: FxHashSet<String> = FxHashSet::default();
        for func in functions_a.iter().chain(functions_b.iter()) {
            for instr in &func.instructions {
                mnemonics.insert(normalized_mnemonic(&instr.mnemonic));
            }
        }
        let mut sorted: Vec<String> = mnemonics.into_iter().collect();
        sorted.sort_unstable();

        let primes = Self::first_n_primes(sorted.len());
        sorted.into_iter().zip(primes).collect()
    }

    fn first_n_primes(n: usize) -> Vec<u64> {
        let mut primes: Vec<u64> = Vec::with_capacity(n);
        let mut candidate = 2u64;
        while primes.len() < n {
            if primes
                .iter()
                .take_while(|&&p| p * p <= candidate)
                .all(|&p| !candidate.is_multiple_of(p))
            {
                primes.push(candidate);
            }
            candidate += 1;
        }
        primes
    }

    /// Native small-primes mnemonic product. This pair-local prime table and
    /// modular product are not Diaphora's SPP. The value is computed modulo a
    /// Mersenne prime so the order-independence property survives arbitrarily
    /// large functions (the old u64 wrapping_mul silently destroyed it via
    /// overflow).
    pub fn calculate_small_primes_product(
        func: &FunctionInfo,
        prime_table: &FxHashMap<String, u64>,
    ) -> u64 {
        const MODULUS: u128 = (1u128 << 61) - 1;
        let mut product = 1u128;

        for instr in &func.instructions {
            let prime = prime_table
                .get(&normalized_mnemonic(&instr.mnemonic))
                .copied()
                .unwrap_or(1);
            product = (product * prime as u128) % MODULUS;
        }

        product as u64
    }

    /// Canonical instruction-content digest used by the strongest matching
    /// phase. CFG shape is keyed separately. Security-relevant literals remain
    /// exact; only operands explicitly typed as relocatable addresses and
    /// generated address symbols are canonicalized.
    pub fn calculate_instruction_content_hash(func: &FunctionInfo) -> String {
        let mut hasher = Sha256::new();
        let mut buf = String::with_capacity(64);
        for instr in &func.instructions {
            write_normalized_instruction_content(&mut buf, instr, false);
            hasher.update(buf.as_bytes());
            hasher.update([0xfe]);
        }
        let result = hasher.finalize();
        hex::encode(&result[..8])
    }

    /// Structural equivalence test: WL-refined label multisets must agree.
    /// Far stronger than the old out-degree-histogram check (which accepted
    /// many non-isomorphic graphs), though still not an exact isomorphism test.
    pub fn is_isomorphic_subgraph(func_a: &FunctionInfo, func_b: &FunctionInfo) -> bool {
        if func_a.basic_blocks.len() != func_b.basic_blocks.len() {
            return false;
        }
        Self::calculate_wl_cfg_hash(func_a) == Self::calculate_wl_cfg_hash(func_b)
    }
}

#[cfg(test)]
mod tests {
    fn branch_graph() -> crate::FunctionInfo {
        crate::FunctionInfo {
            address: 100,
            basic_blocks: vec![
                crate::BasicBlockInfo {
                    address: 100,
                    edges: vec![110, 120],
                    ..Default::default()
                },
                crate::BasicBlockInfo {
                    address: 110,
                    edges: vec![130],
                    ..Default::default()
                },
                crate::BasicBlockInfo {
                    address: 120,
                    edges: vec![130, 140],
                    ..Default::default()
                },
                crate::BasicBlockInfo {
                    address: 130,
                    ..Default::default()
                },
                crate::BasicBlockInfo {
                    address: 140,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn md_and_topology_features_ignore_block_order_and_relocation() {
        let a = branch_graph();
        let expected = super::DiffAlgorithms::calculate_md_index(&a);
        let mut b = a.clone();
        b.basic_blocks.swap(0, 2);
        assert_eq!(expected, super::DiffAlgorithms::calculate_md_index(&b));
        for block in &mut b.basic_blocks {
            if block.address == 110 {
                block.address = 125;
            }
            for edge in &mut block.edges {
                if *edge == 110 {
                    *edge = 125;
                }
            }
            block.edges.reverse();
        }
        assert_eq!(expected, super::DiffAlgorithms::calculate_md_index(&b));
        let (_, details) = super::DiffAlgorithms::compute_match_details(&a, &b);
        assert_eq!(details.cfg_similarity, 1.0);
        assert_eq!(details.edge_similarity, 1.0);
    }

    #[test]
    fn equal_graph_counts_do_not_imply_perfect_topology_similarity() {
        let a = branch_graph();
        let mut b = a.clone();
        b.basic_blocks[0].edges = vec![120, 130];
        b.basic_blocks[2].edges = vec![110, 140];
        let (_, details) = super::DiffAlgorithms::compute_match_details(&a, &b);
        assert!(details.cfg_similarity < 1.0);
        assert!(details.edge_similarity < 1.0);
    }

    #[test]
    fn absent_body_evidence_does_not_award_similarity() {
        let (score, _) = super::DiffAlgorithms::compute_match_details(
            &crate::FunctionInfo::default(),
            &crate::FunctionInfo::default(),
        );
        assert_eq!(score, 0.0);
    }

    #[test]
    fn reordered_operand_writes_reduce_similarity() {
        let instructions: Vec<_> = ["1", "2"]
            .iter()
            .map(|value| crate::InstructionInfo {
                mnemonic: "mov".into(),
                operands: vec!["eax".into(), (*value).into()],
                ..Default::default()
            })
            .collect();
        let a = crate::FunctionInfo {
            instructions: instructions.clone(),
            basic_blocks: vec![crate::BasicBlockInfo {
                instructions,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut b = a.clone();
        b.instructions.reverse();
        b.basic_blocks[0].instructions.reverse();
        assert!(super::DiffAlgorithms::calculate_function_similarity(&a, &b) < 1.0);
        assert_eq!(
            super::classify_content_match(&a, &b),
            crate::types::ContentMatch::Changed
        );
    }

    use super::*;
    use crate::{BasicBlockInfo, InstructionInfo};

    fn one_instruction_function(name: &str, address: u64) -> FunctionInfo {
        let instruction = InstructionInfo {
            address,
            mnemonic: "ret".into(),
            length: 1,
            ..Default::default()
        };
        FunctionInfo {
            name: name.into(),
            address,
            basic_blocks: vec![BasicBlockInfo {
                address,
                size: 1,
                instructions: vec![instruction.clone()],
                instruction_count: 1,
                ..Default::default()
            }],
            instructions: vec![instruction],
            instruction_count: 1,
            ..Default::default()
        }
    }

    #[test]
    fn body_similarity_normalization_and_patch_evidence_cases() {
        // Renames (generated or meaningful) do not reduce body similarity.
        for (name_a, name_b) in [("sub_1000", "parse_header"), ("parse_header", "write_footer")] {
            let a = one_instruction_function(name_a, 0x1000);
            let b = one_instruction_function(name_b, 0x2000);
            let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
            assert!((similarity - 1.0).abs() < 1e-9, "{name_a} vs {name_b}");
            assert!(details.name_similarity < 1.0);
        }

        // Single-instruction operand normalization: relocations match (1.0),
        // while meaningful symbol/integer/operand changes remain patch evidence (< 1.0).
        type OperandCase<'a> = (&'a str, &'a str, &'a [&'a str], &'a [&'a str], &'a [u8], bool);
        let cases: &[OperandCase<'_>] = &[
            ("operand_change", "cmp", &["eax", "1"], &["eax", "2"], &[], false),
            ("relocated_large_address", "call", &["0x140001000"], &["0x180002000"], &[5], true),
            ("relocated_generated_data", "mov", &["eax", "data_140001000"], &["eax", "data_180002000"], &[3, 65], true),
            ("relocated_generated_code", "call", &["sub_140001000"], &["sub_180002000"], &[64], true),
            ("meaningful_code_symbol", "call", &["memcpy"], &["memmove"], &[64], false),
            ("meaningful_data_symbol", "mov", &["data_buffer"], &["data_limit"], &[65], false),
            ("generated_looking_user_symbol", "mov", &["database_deadbeef"], &["database_cafebabe"], &[65], false),
            ("changed_large_integer", "cmp", &["eax", "0x10000"], &["eax", "0x20000"], &[3, 4], false),
        ];
        for &(label, mnemonic, ops_a, ops_b, types, expect_equal) in cases {
            let mut a = one_instruction_function("fn_a", 0x1000);
            let mut b = one_instruction_function("fn_a", 0x2000);
            a.instructions[0].mnemonic = mnemonic.into();
            b.instructions[0].mnemonic = mnemonic.into();
            a.instructions[0].operands = ops_a.iter().map(|s| (*s).into()).collect();
            b.instructions[0].operands = ops_b.iter().map(|s| (*s).into()).collect();
            a.instructions[0].operand_types = types.to_vec();
            b.instructions[0].operand_types = types.to_vec();
            a.basic_blocks[0].instructions = a.instructions.clone();
            b.basic_blocks[0].instructions = b.instructions.clone();
            let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
            if expect_equal {
                assert!((similarity - 1.0).abs() < 1e-9, "{label}");
                assert_eq!(details.instruction_similarity, 1.0, "{label}");
            } else {
                assert!(similarity < 1.0, "{label}");
                assert_eq!(details.instruction_similarity, 0.0, "{label}");
            }
        }
    }

    #[test]
    fn content_status_separates_exact_relocations_and_real_changes() {
        let exact_a = one_instruction_function("read_table", 0x1000);
        let exact_b = one_instruction_function("read_table", 0x2000);
        assert_eq!(
            classify_content_match(&exact_a, &exact_b),
            ContentMatch::Exact
        );

        let mut relocated_a = exact_a.clone();
        let mut relocated_b = exact_b.clone();
        relocated_a.instructions[0].mnemonic = "mov".into();
        relocated_b.instructions[0].mnemonic = "mov".into();
        relocated_a.instructions[0].operands = vec!["data_140001000".into()];
        relocated_b.instructions[0].operands = vec!["data_180002000".into()];
        relocated_a.instructions[0].operand_types = vec![65];
        relocated_b.instructions[0].operand_types = vec![65];
        relocated_a.basic_blocks[0].instructions = relocated_a.instructions.clone();
        relocated_b.basic_blocks[0].instructions = relocated_b.instructions.clone();
        assert_eq!(
            classify_content_match(&relocated_a, &relocated_b),
            ContentMatch::Cosmetic
        );

        relocated_b.instructions[0].operands = vec!["data_limit".into()];
        relocated_b.basic_blocks[0].instructions = relocated_b.instructions.clone();
        assert_eq!(
            classify_content_match(&relocated_a, &relocated_b),
            ContentMatch::Changed
        );
    }

    #[test]
    fn incoming_callers_do_not_change_a_callee_body_status() {
        let mut a = one_instruction_function("memset", 0x1000);
        let mut b = one_instruction_function("memset", 0x2000);
        a.callers = vec![0x3000];
        b.callers = vec![0x4000, 0x5000];
        assert_eq!(classify_content_match(&a, &b), ContentMatch::Exact);
    }

    #[test]
    fn small_primes_key_is_order_and_case_independent_but_counts_multiplicity() {
        let make = |mnemonics: &[&str]| FunctionInfo {
            instructions: mnemonics
                .iter()
                .map(|mnemonic| InstructionInfo {
                    mnemonic: (*mnemonic).into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let a = make(&["mov", "ADD", "ret"]);
        let b = make(&["ret", "add", "MOV"]);
        let c = make(&["ret", "add", "mov", "mov"]);
        let table = DiffAlgorithms::build_mnemonic_prime_table(
            std::slice::from_ref(&a),
            &[b.clone(), c.clone()],
        );
        assert_eq!(
            DiffAlgorithms::calculate_small_primes_product(&a, &table),
            DiffAlgorithms::calculate_small_primes_product(&b, &table)
        );
        assert_ne!(
            DiffAlgorithms::calculate_small_primes_product(&a, &table),
            DiffAlgorithms::calculate_small_primes_product(&c, &table)
        );
    }
}

#[cfg(test)]
mod authenticated_call_tests {
    use super::is_call_mnemonic;
    #[test]
    fn arm64_authenticated_calls_are_calls() {
        for mnemonic in ["blraa", "blrab", "blraaz", "blrabz"] {
            assert!(is_call_mnemonic(mnemonic));
        }
        for mnemonic in ["braa", "brab", "retaa", "retab"] {
            assert!(!is_call_mnemonic(mnemonic));
        }
    }
}

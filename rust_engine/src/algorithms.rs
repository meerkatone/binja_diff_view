use crate::similarity::SimilarityAnalyzer;
use crate::types::{
    is_generated_function_name, ContentMatch, FunctionInfo, MatchDetails, MatchType,
};
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use sha2::{Digest, Sha256};
use std::hash::{Hash, Hasher};

pub struct DiffAlgorithms;

/// Immutable features reused while a function participates in many candidate
/// comparisons. Building these histograms and sets once avoids repeatedly
/// walking the same instruction and block vectors in every matching phase.
pub(crate) struct FunctionFeatures {
    bb_mnemonic_counts: FxHashMap<u64, usize>,
    instruction_content_counts: FxHashMap<u64, usize>,
    instruction_pairs: FxHashMap<(u64, u64), usize>,
    instruction_sequence: Vec<u64>,
    topology_nodes: FxHashMap<u64, usize>,
    topology_edges: FxHashMap<(u64, u64), usize>,
    cfg_node_count: usize,
    cfg_internal_edge_count: usize,
    has_any_edge: bool,
    constants: FxHashSet<u64>,
    named_callees: FxHashSet<u64>,
    strings: FxHashSet<String>,
}

impl FunctionFeatures {
    pub(crate) fn retrieval_strings(&self) -> &FxHashSet<String> {
        &self.strings
    }

    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        // Hash table capacity includes an allowance for control bytes/alignment.
        fn table<K, V>(map: &FxHashMap<K, V>) -> usize {
            map.capacity() * (std::mem::size_of::<(K, V)>() + 16)
        }
        fn set<K>(set: &FxHashSet<K>) -> usize {
            set.capacity() * (std::mem::size_of::<K>() + 16)
        }
        table(&self.bb_mnemonic_counts)
            + table(&self.instruction_content_counts)
            + table(&self.instruction_pairs)
            + self.instruction_sequence.capacity() * std::mem::size_of::<u64>()
            + table(&self.topology_nodes)
            + table(&self.topology_edges)
            + set(&self.constants)
            + set(&self.named_callees)
            + set(&self.strings)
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
        0.5 * counts + 0.5 * histogram_overlap(&self.topology_nodes, &other.topology_nodes)
    }
}

fn histogram_overlap<K: Eq + Hash>(a: &FxHashMap<K, usize>, b: &FxHashMap<K, usize>) -> f64 {
    let total = a.values().sum::<usize>().max(b.values().sum());
    if total == 0 {
        return 0.0;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    small
        .iter()
        .map(|(key, n)| n.min(large.get(key).unwrap_or(&0)))
        .sum::<usize>() as f64
        / total as f64
}

fn jaccard_u64(set_a: &FxHashSet<u64>, set_b: &FxHashSet<u64>) -> f64 {
    if set_a.is_empty() && set_b.is_empty() {
        return 0.0;
    }
    let (small, large) = if set_a.len() <= set_b.len() {
        (set_a, set_b)
    } else {
        (set_b, set_a)
    };
    let intersection = small.iter().filter(|item| large.contains(*item)).count();
    let union = set_a.len() + set_b.len() - intersection;
    intersection as f64 / union as f64
}

type TopologyHistograms = (FxHashMap<u64, usize>, FxHashMap<(u64, u64), usize>, usize);

// Topological labels are independent of instruction text and address ordering.
// Histogram overlap is a structural proxy, not an established node mapping.
fn topology_histograms(func: &FunctionInfo) -> TopologyHistograms {
    let succ = internal_successors(func);
    let mut pred = vec![Vec::new(); succ.len()];
    let mut internal_edge_count = 0usize;
    for (a, bs) in succ.iter().enumerate() {
        internal_edge_count += bs.len();
        for &b in bs {
            pred[b].push(a);
        }
    }
    let mut labels: Vec<_> = (0..succ.len())
        .map(|i| stable_hash(&(pred[i].len(), succ[i].len())))
        .collect();
    let mut next_labels = vec![0u64; succ.len()];
    let mut before = Vec::new();
    let mut after = Vec::new();
    for _ in 0..2 {
        for i in 0..succ.len() {
            before.clear();
            before.extend(pred[i].iter().map(|&j| labels[j]));
            before.sort_unstable();
            after.clear();
            after.extend(succ[i].iter().map(|&j| labels[j]));
            after.sort_unstable();
            next_labels[i] = stable_hash(&(labels[i], &before, &after));
        }
        std::mem::swap(&mut labels, &mut next_labels);
    }
    let (mut nodes, mut edges) = (FxHashMap::default(), FxHashMap::default());
    for (a, bs) in succ.iter().enumerate() {
        *nodes.entry(labels[a]).or_insert(0) += 1;
        for &b in bs {
            *edges.entry((labels[a], labels[b])).or_insert(0) += 1;
        }
    }
    (nodes, edges, internal_edge_count)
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

fn write_normalized_instruction_content(out: &mut String, instruction: &crate::InstructionInfo) {
    out.clear();
    push_ascii_lowercase(out, instruction.mnemonic.trim());
    for (index, operand) in instruction.operands.iter().enumerate() {
        out.push('\u{1f}');
        write_normalized_operand(
            out,
            operand,
            instruction.operand_types.get(index).copied(),
        );
    }
}

pub(crate) fn normalized_instruction_content(instruction: &crate::InstructionInfo) -> String {
    let mut key = String::with_capacity(instruction.mnemonic.len() + instruction.operands.len() * 8);
    write_normalized_instruction_content(&mut key, instruction);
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

/// True for call-like mnemonics across common architectures.
pub(crate) fn is_call_mnemonic(m: &str) -> bool {
    let m = m.trim();
    m == "call"
        || m == "callq"
        || m == "calll"
        || m == "bl"
        || m == "blx"
        || matches!(m, "blr" | "blraa" | "blrab" | "blraaz" | "blrabz")
        || m == "jal"
        || m == "jalr"
}

/// True for return-like mnemonics across common architectures.
fn is_return_mnemonic(m: &str) -> bool {
    let m = m.trim();
    m.starts_with("ret") || m == "bx lr" || m == "jr ra"
}

fn is_informative_name(name: &str) -> bool {
    !is_generated_function_name(name)
}

impl DiffAlgorithms {
    pub(crate) fn function_features(func: &FunctionInfo) -> FunctionFeatures {
        let mut bb_mnemonic_counts = FxHashMap::default();
        let mut instruction_content_counts = FxHashMap::default();
        let mut constants = FxHashSet::default();
        let mut named_callees = FxHashSet::default();
        let mut strings: FxHashSet<_> = func.strings.iter().cloned().collect();

        let mut has_any_edge = false;
        for block in &func.basic_blocks {
            if !block.edges.is_empty() {
                has_any_edge = true;
            }
            *bb_mnemonic_counts
                .entry(stable_hash(&block.mnemonic_hash))
                .or_insert(0) += 1;
        }
        let mut instruction_sequence = Vec::with_capacity(func.instructions.len());
        let mut normalized_buf = String::with_capacity(64);
        for instruction in &func.instructions {
            write_normalized_instruction_content(&mut normalized_buf, instruction);
            let instr_hash = stable_hash(&normalized_buf);
            instruction_sequence.push(instr_hash);
            *instruction_content_counts.entry(instr_hash).or_insert(0) += 1;

            let is_call = is_call_mnemonic(&instruction.mnemonic.trim().to_ascii_lowercase());
            for (index, operand) in instruction.operands.iter().enumerate() {
                let token_type = instruction.operand_types.get(index).copied();
                // Capture non-generated named/imported call targets as a strong
                // cross-build identity signal (similar to BinDiff/Diaphora).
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
                        named_callees.insert(stable_hash(&canonical.to_ascii_lowercase()));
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
                        constants.insert(value);
                    }
                }
                if operand.starts_with('"') && operand.ends_with('"') {
                    strings.insert(operand.clone());
                }
            }
        }

        let mut instruction_pairs = FxHashMap::default();
        for pair in instruction_sequence.windows(2) {
            *instruction_pairs.entry((pair[0], pair[1])).or_insert(0) += 1;
        }
        let (topology_nodes, topology_edges, cfg_internal_edge_count) = topology_histograms(func);
        FunctionFeatures {
            topology_nodes,
            topology_edges,
            instruction_pairs,
            instruction_sequence,
            bb_mnemonic_counts,
            instruction_content_counts,
            cfg_node_count: func.basic_blocks.len(),
            cfg_internal_edge_count,
            has_any_edge,
            constants,
            named_callees,
            strings,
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
        let cfg_similarity = sanitize_score(
            if !func_a.cfg_hash.is_empty() && func_a.cfg_hash == func_b.cfg_hash {
                1.0
            } else {
                features_a.structural_similarity(features_b)
            },
        );
        let multiset_similarity = |a: &FxHashMap<u64, usize>,
                                   b: &FxHashMap<u64, usize>,
                                   count_a: usize,
                                   count_b: usize| {
            if count_a == 0 && count_b == 0 {
                return 1.0;
            }
            if count_a == 0 || count_b == 0 {
                return 0.0;
            }
            let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
            let matched: usize = small
                .iter()
                .map(|(key, count)| count.min(large.get(key).unwrap_or(&0)))
                .sum();
            matched as f64 / count_a.max(count_b) as f64
        };
        let bb_similarity = sanitize_score(multiset_similarity(
            &features_a.bb_mnemonic_counts,
            &features_b.bb_mnemonic_counts,
            func_a.basic_blocks.len(),
            func_b.basic_blocks.len(),
        ));
        let instruction_multiset = sanitize_score(multiset_similarity(
            &features_a.instruction_content_counts,
            &features_b.instruction_content_counts,
            func_a.instructions.len(),
            func_b.instructions.len(),
        ));
        // Adjacent normalized instruction pairs retain operand order without
        // running a quadratic alignment for every retrieval candidate.
        let pair_count_a = features_a.instruction_sequence.len().saturating_sub(1);
        let pair_count_b = features_b.instruction_sequence.len().saturating_sub(1);
        let instruction_similarity = if pair_count_a.max(pair_count_b) > 0 {
            let (small, large) = if features_a.instruction_pairs.len()
                <= features_b.instruction_pairs.len()
            {
                (&features_a.instruction_pairs, &features_b.instruction_pairs)
            } else {
                (&features_b.instruction_pairs, &features_a.instruction_pairs)
            };
            let overlap: usize = small
                .iter()
                .map(|(key, count)| count.min(large.get(key).unwrap_or(&0)))
                .sum();
            0.5 * instruction_multiset
                + 0.5 * overlap as f64 / pair_count_a.max(pair_count_b) as f64
        } else {
            instruction_multiset
        };
        let edge_similarity =
            histogram_overlap(&features_a.topology_edges, &features_b.topology_edges);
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
        let has_named_callees =
            !features_a.named_callees.is_empty() || !features_b.named_callees.is_empty();
        let call_similarity = sanitize_score(match (has_callees, has_named_callees) {
            (true, true) => {
                0.4 * SimilarityAnalyzer::function_call_similarity(func_a, func_b)
                    + 0.6 * jaccard_u64(&features_a.named_callees, &features_b.named_callees)
            }
            (true, false) => SimilarityAnalyzer::function_call_similarity(func_a, func_b),
            (false, true) => jaccard_u64(&features_a.named_callees, &features_b.named_callees),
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
        let (small, large) = if a.instruction_content_counts.len()
            <= b.instruction_content_counts.len()
        {
            (&a.instruction_content_counts, &b.instruction_content_counts)
        } else {
            (&b.instruction_content_counts, &a.instruction_content_counts)
        };
        let overlap: usize = small
            .iter()
            .map(|(key, count)| count.min(large.get(key).unwrap_or(&0)))
            .sum();
        let count = a
            .instruction_sequence
            .len()
            .max(b.instruction_sequence.len());
        if count == 0 {
            0.0
        } else {
            overlap as f64 / count as f64
        }
    }

    pub(crate) fn retrieval_similarity(a: &FunctionFeatures, b: &FunctionFeatures) -> f64 {
        Self::instruction_content_overlap(a, b)
            + jaccard_u64(&a.constants, &b.constants)
            + jaccard_u64(&a.named_callees, &b.named_callees)
            + SimilarityAnalyzer::jaccard_similarity(&a.strings, &b.strings)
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
    ) -> Option<f64> {
        let mut weighted = features_a.structural_similarity(features_b) * 0.3;
        let mut total = 0.3;
        let has_callees = !func_a.callees.is_empty() || !func_b.callees.is_empty();
        let has_named_callees =
            !features_a.named_callees.is_empty() || !features_b.named_callees.is_empty();
        if has_callees || has_named_callees {
            let call_sim = match (has_callees, has_named_callees) {
                (true, true) => {
                    0.4 * SimilarityAnalyzer::function_call_similarity(func_a, func_b)
                        + 0.6 * jaccard_u64(&features_a.named_callees, &features_b.named_callees)
                }
                (true, false) => SimilarityAnalyzer::function_call_similarity(func_a, func_b),
                (false, true) => jaccard_u64(&features_a.named_callees, &features_b.named_callees),
                (false, false) => 0.0,
            };
            weighted += call_sim * 0.2;
            total += 0.2;
        }
        if !features_a.constants.is_empty() || !features_b.constants.is_empty() {
            weighted += jaccard_u64(&features_a.constants, &features_b.constants) * 0.2;
            total += 0.2;
        }
        if !features_a.strings.is_empty() || !features_b.strings.is_empty() {
            weighted +=
                SimilarityAnalyzer::jaccard_similarity(&features_a.strings, &features_b.strings)
                    * 0.1;
            total += 0.1;
        }
        let has_instructions = !func_a.instructions.is_empty() || !func_b.instructions.is_empty();
        if has_instructions {
            let total_with_seq = total + 0.2;
            // Tight upper bound before running O(n*m) sequence edit distance:
            // sequence similarity cannot exceed min(len_a, len_b) / max(len_a, len_b).
            let max_len = func_a.instructions.len().max(func_b.instructions.len());
            let min_len = func_a.instructions.len().min(func_b.instructions.len());
            let seq_upper = if max_len == 0 {
                1.0
            } else {
                min_len as f64 / max_len as f64
            };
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
            // Deterministic successor order regardless of extraction order.
            let mut targets: Vec<u64> = bb.edges.clone();
            targets.sort_unstable();
            for target in targets {
                if let Some(&j) = addr_to_idx.get(&target) {
                    succs[i].push(j);
                    in_deg[j] += 1;
                }
            }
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
        for instr in &func.instructions {
            hasher.update(normalized_instruction_content(instr).as_bytes());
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
    fn generated_name_does_not_penalize_symbolized_body_match() {
        let stripped = one_instruction_function("sub_1000", 0x1000);
        let symbolized = one_instruction_function("parse_header", 0x2000);
        let (similarity, details) = DiffAlgorithms::compute_match_details(&stripped, &symbolized);
        assert!((similarity - 1.0).abs() < 1e-9);
        assert!(details.name_similarity < 1.0);
    }

    #[test]
    fn meaningful_rename_does_not_reduce_body_similarity() {
        let a = one_instruction_function("parse_header", 0x1000);
        let b = one_instruction_function("write_footer", 0x2000);
        let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!((similarity - 1.0).abs() < 1e-9);
        assert!(details.name_similarity < 1.0);
    }

    #[test]
    fn operand_change_reduces_body_similarity() {
        let mut a = one_instruction_function("sub_1000", 0x1000);
        let mut b = one_instruction_function("sub_2000", 0x2000);
        a.instructions[0].mnemonic = "cmp".into();
        b.instructions[0].mnemonic = "cmp".into();
        a.instructions[0].operands = vec!["eax".into(), "1".into()];
        b.instructions[0].operands = vec!["eax".into(), "2".into()];
        a.basic_blocks[0].instructions = a.instructions.clone();
        b.basic_blocks[0].instructions = b.instructions.clone();
        let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!(similarity < 1.0);
        assert_eq!(details.instruction_similarity, 0.0);
    }

    #[test]
    fn relocated_large_address_does_not_reduce_body_similarity() {
        let mut a = one_instruction_function("sub_1000", 0x1000);
        let mut b = one_instruction_function("sub_2000", 0x2000);
        a.instructions[0].mnemonic = "call".into();
        b.instructions[0].mnemonic = "call".into();
        a.instructions[0].operands = vec!["0x140001000".into()];
        b.instructions[0].operands = vec!["0x180002000".into()];
        a.instructions[0].operand_types = vec![5];
        b.instructions[0].operand_types = vec![5];
        a.basic_blocks[0].instructions = a.instructions.clone();
        b.basic_blocks[0].instructions = b.instructions.clone();
        let (similarity, _) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!((similarity - 1.0).abs() < 1e-9);
    }

    #[test]
    fn relocated_generated_data_symbol_does_not_reduce_body_similarity() {
        let mut a = one_instruction_function("read_flag", 0x1000);
        let mut b = one_instruction_function("read_flag", 0x2000);
        a.instructions[0].mnemonic = "mov".into();
        b.instructions[0].mnemonic = "mov".into();
        a.instructions[0].operands = vec!["eax".into(), "data_140001000".into()];
        b.instructions[0].operands = vec!["eax".into(), "data_180002000".into()];
        a.instructions[0].operand_types = vec![3, 65];
        b.instructions[0].operand_types = vec![3, 65];
        a.basic_blocks[0].instructions = a.instructions.clone();
        b.basic_blocks[0].instructions = b.instructions.clone();
        let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!((similarity - 1.0).abs() < 1e-9);
        assert_eq!(details.instruction_similarity, 1.0);
    }

    #[test]
    fn relocated_generated_code_symbol_does_not_reduce_body_similarity() {
        let mut a = one_instruction_function("dispatch", 0x1000);
        let mut b = one_instruction_function("dispatch", 0x2000);
        a.instructions[0].mnemonic = "call".into();
        b.instructions[0].mnemonic = "call".into();
        a.instructions[0].operands = vec!["sub_140001000".into()];
        b.instructions[0].operands = vec!["sub_180002000".into()];
        a.instructions[0].operand_types = vec![64];
        b.instructions[0].operand_types = vec![64];
        a.basic_blocks[0].instructions = a.instructions.clone();
        b.basic_blocks[0].instructions = b.instructions.clone();
        let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!((similarity - 1.0).abs() < 1e-9);
        assert_eq!(details.instruction_similarity, 1.0);
    }

    #[test]
    fn meaningful_symbol_change_remains_patch_evidence() {
        let mut a = one_instruction_function("dispatch", 0x1000);
        let mut b = one_instruction_function("dispatch", 0x2000);
        a.instructions[0].mnemonic = "call".into();
        b.instructions[0].mnemonic = "call".into();
        a.instructions[0].operands = vec!["memcpy".into()];
        b.instructions[0].operands = vec!["memmove".into()];
        a.instructions[0].operand_types = vec![64];
        b.instructions[0].operand_types = vec![64];
        a.basic_blocks[0].instructions = a.instructions.clone();
        b.basic_blocks[0].instructions = b.instructions.clone();
        let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!(similarity < 1.0);
        assert_eq!(details.instruction_similarity, 0.0);
    }

    #[test]
    fn meaningful_data_symbol_change_remains_patch_evidence() {
        let mut a = one_instruction_function("read_table", 0x1000);
        let mut b = one_instruction_function("read_table", 0x2000);
        a.instructions[0].mnemonic = "mov".into();
        b.instructions[0].mnemonic = "mov".into();
        a.instructions[0].operands = vec!["data_buffer".into()];
        b.instructions[0].operands = vec!["data_limit".into()];
        a.instructions[0].operand_types = vec![65];
        b.instructions[0].operand_types = vec![65];
        a.basic_blocks[0].instructions = a.instructions.clone();
        b.basic_blocks[0].instructions = b.instructions.clone();
        let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!(similarity < 1.0);
        assert_eq!(details.instruction_similarity, 0.0);
    }

    #[test]
    fn generated_looking_user_symbol_without_known_prefix_remains_patch_evidence() {
        let mut a = one_instruction_function("read_table", 0x1000);
        let mut b = one_instruction_function("read_table", 0x2000);
        a.instructions[0].mnemonic = "mov".into();
        b.instructions[0].mnemonic = "mov".into();
        a.instructions[0].operands = vec!["database_deadbeef".into()];
        b.instructions[0].operands = vec!["database_cafebabe".into()];
        a.instructions[0].operand_types = vec![65];
        b.instructions[0].operand_types = vec![65];
        a.basic_blocks[0].instructions = a.instructions.clone();
        b.basic_blocks[0].instructions = b.instructions.clone();
        let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!(similarity < 1.0);
        assert_eq!(details.instruction_similarity, 0.0);
    }

    #[test]
    fn changed_large_integer_remains_patch_evidence() {
        let mut a = one_instruction_function("sub_1000", 0x1000);
        let mut b = one_instruction_function("sub_2000", 0x2000);
        a.instructions[0].mnemonic = "cmp".into();
        b.instructions[0].mnemonic = "cmp".into();
        a.instructions[0].operands = vec!["eax".into(), "0x10000".into()];
        b.instructions[0].operands = vec!["eax".into(), "0x20000".into()];
        a.instructions[0].operand_types = vec![3, 4];
        b.instructions[0].operand_types = vec![3, 4];
        a.basic_blocks[0].instructions = a.instructions.clone();
        b.basic_blocks[0].instructions = b.instructions.clone();
        let (similarity, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!(similarity < 1.0);
        assert_eq!(details.instruction_similarity, 0.0);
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

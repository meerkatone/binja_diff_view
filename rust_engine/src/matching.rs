use crate::algorithms::{DiffAlgorithms, FunctionFeatures};
use crate::types::{
    is_generated_function_name, FunctionInfo, FunctionMatch, MatchDetails, MatchType,
};
use anyhow::{bail, Result};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::VecDeque;

#[derive(Clone)]
struct Candidate {
    a: usize,
    b: usize,
    similarity: f64,
    pairing_score: f64,
    ambiguity_margin: f64,
    details: MatchDetails,
}

/// Immutable trusted correspondence. Only unique exact/name seeds are binding.
/// Neighbor facts include tentative context, recomputed against each complete
/// snapshot. Tentative context only affects ranking, never reservations. No cross-product
/// of duplicate-key buckets is materialized here.
struct TrustedMatchEvidence {
    anchors_a: FxHashMap<usize, usize>,
    anchors_b: FxHashMap<usize, usize>,
    context_a: FxHashMap<usize, usize>,
    context_b: FxHashMap<usize, usize>,
    callers_a: Vec<FxHashSet<usize>>,
    callers_b: Vec<FxHashSet<usize>>,
    callees_a: Vec<FxHashSet<usize>>,
    callees_b: Vec<FxHashSet<usize>>,
    caller_memberships_a: Vec<Vec<usize>>,
    callee_memberships_a: Vec<Vec<usize>>,
    caller_memberships_b: Vec<Vec<usize>>,
    callee_memberships_b: Vec<Vec<usize>>,
}

impl TrustedMatchEvidence {
    fn new(functions_a: &[FunctionInfo], functions_b: &[FunctionInfo]) -> Self {
        let neighborhoods = |functions: &[FunctionInfo]| {
            let indices: FxHashMap<_, _> = functions
                .iter()
                .enumerate()
                .map(|(i, f)| (f.address, i))
                .collect();
            let callers: Vec<FxHashSet<usize>> = functions
                .iter()
                .map(|f| {
                    f.callers
                        .iter()
                        .filter_map(|a| indices.get(a).copied())
                        .collect()
                })
                .collect();
            let callees: Vec<FxHashSet<usize>> = functions
                .iter()
                .map(|f| {
                    f.callees
                        .iter()
                        .filter_map(|a| indices.get(a).copied())
                        .collect()
                })
                .collect();
            (callers, callees)
        };
        let (callers_a, callees_a) = neighborhoods(functions_a);
        let (callers_b, callees_b) = neighborhoods(functions_b);
        // Invert neighbor sets exactly as extracted. The callers and callees
        // lists need not be reciprocal in an incomplete analysis.
        let memberships = |neighbors: &[FxHashSet<usize>]| {
            let mut inverse = vec![Vec::new(); neighbors.len()];
            for (function, members) in neighbors.iter().enumerate() {
                for &member in members {
                    inverse[member].push(function);
                }
            }
            inverse
        };
        let caller_memberships_a = memberships(&callers_a);
        let callee_memberships_a = memberships(&callees_a);
        let caller_memberships_b = memberships(&callers_b);
        let callee_memberships_b = memberships(&callees_b);
        Self {
            anchors_a: FxHashMap::default(),
            anchors_b: FxHashMap::default(),
            context_a: FxHashMap::default(),
            context_b: FxHashMap::default(),
            callers_a,
            callers_b,
            callees_a,
            callees_b,
            caller_memberships_a,
            callee_memberships_a,
            caller_memberships_b,
            callee_memberships_b,
        }
    }

    #[cfg(test)]
    /// Enumerate only pairs with at least one mapped neighbor in common.
    /// A pair without positive support cannot pass the refinement gate.
    fn neighbor_supported_pairs(
        &self,
        group_a: &[usize],
        group_b: &[usize],
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<Vec<(usize, usize)>> {
        if self.anchors_a.is_empty() && self.context_a.is_empty() {
            return Ok(Vec::new());
        }
        let eligible_b: FxHashSet<usize> = group_b.iter().copied().collect();
        let mut pairs = FxHashSet::default();
        for &a in group_a {
            if cancelled() {
                bail!("function matching cancelled");
            }
            for (left, inverse) in [
                (&self.callers_a[a], &self.caller_memberships_b),
                (&self.callees_a[a], &self.callee_memberships_b),
            ] {
                for neighbor in left {
                    if cancelled() {
                        bail!("function matching cancelled");
                    }
                    if let Some(&mapped) = self
                        .context_a
                        .get(neighbor)
                        .or_else(|| self.anchors_a.get(neighbor))
                    {
                        for &b in &inverse[mapped] {
                            if cancelled() {
                                bail!("function matching cancelled");
                            }
                            if eligible_b.contains(&b) {
                                pairs.insert((a, b));
                            }
                        }
                    }
                }
            }
        }
        let mut pairs: Vec<_> = pairs.into_iter().collect();
        pairs.sort_unstable();
        Ok(pairs)
    }

    fn seed_unique<K: std::hash::Hash + Eq>(
        &mut self,
        keys_a: &[Option<K>],
        keys_b: &[Option<K>],
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<()> {
        // Count the complete bucket, including already reserved endpoints.
        // Removing a conflict must not manufacture a new unique name proof.
        let buckets = |keys: &[Option<K>]| -> Result<FxHashMap<usize, usize>> {
            let mut by_key: FxHashMap<&K, (usize, usize)> = FxHashMap::default();
            for (index, key) in keys.iter().enumerate() {
                if cancelled() {
                    bail!("function matching cancelled");
                }
                if let Some(key) = key {
                    let entry = by_key.entry(key).or_insert((index, 0));
                    entry.1 += 1;
                }
            }
            Ok(by_key.into_values().filter(|(_, n)| *n == 1).collect())
        };
        let unique_a = buckets(keys_a)?;
        let unique_b = buckets(keys_b)?;
        let by_key_b: FxHashMap<&K, usize> = unique_b
            .keys()
            .map(|&i| (keys_b[i].as_ref().unwrap(), i))
            .collect();
        for (a, key) in keys_a.iter().enumerate() {
            if cancelled() {
                bail!("function matching cancelled");
            }
            if !unique_a.contains_key(&a) || self.anchors_a.contains_key(&a) {
                continue;
            }
            if let Some(&b) = by_key_b.get(key.as_ref().unwrap()) {
                if !self.anchors_b.contains_key(&b) {
                    self.anchors_a.insert(a, b);
                    self.anchors_b.insert(b, a);
                }
            }
        }
        Ok(())
    }

    fn allows(&self, a: usize, b: usize) -> bool {
        self.anchors_a.get(&a).is_none_or(|&mapped| mapped == b)
            && self.anchors_b.get(&b).is_none_or(|&mapped| mapped == a)
    }

    fn neighbor_counts(&self, a: usize, b: usize) -> (usize, usize) {
        let (mut support, mut contradiction) = (0, 0);
        for (left, right) in [
            (&self.callers_a[a], &self.callers_b[b]),
            (&self.callees_a[a], &self.callees_b[b]),
        ] {
            for neighbor in left {
                if let Some(mapped) = self
                    .context_a
                    .get(neighbor)
                    .or_else(|| self.anchors_a.get(neighbor))
                {
                    if right.contains(mapped) {
                        support += 1;
                    } else {
                        contradiction += 1;
                    }
                }
            }
            for neighbor in right {
                if let Some(mapped) = self
                    .context_b
                    .get(neighbor)
                    .or_else(|| self.anchors_b.get(neighbor))
                {
                    if !left.contains(mapped) {
                        contradiction += 1;
                    }
                }
            }
        }
        (support, contradiction)
    }

    // Prune against a complete snapshot, including loss of an anchored support
    // path. Removal can invalidate dependents, so repeat to a decreasing closure.
    fn prune_context(
        &mut self,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<Vec<(usize, usize)>> {
        let mut removed = Vec::new();
        loop {
            let mut reachable: FxHashSet<usize> = self.anchors_a.keys().copied().collect();
            let mut queue: VecDeque<usize> = reachable.iter().copied().collect();
            while let Some(a) = queue.pop_front() {
                if cancelled() {
                    bail!("function matching cancelled");
                }
                let b = self
                    .anchors_a
                    .get(&a)
                    .or_else(|| self.context_a.get(&a))
                    .unwrap();
                for (left, right) in [
                    (&self.callers_a[a], &self.callers_b[*b]),
                    (&self.callees_a[a], &self.callees_b[*b]),
                ] {
                    for &next in left {
                        if self
                            .context_a
                            .get(&next)
                            .is_some_and(|mapped| right.contains(mapped))
                            && reachable.insert(next)
                        {
                            queue.push_back(next);
                        }
                    }
                }
            }
            let invalid: Vec<_> = self
                .context_a
                .iter()
                .filter_map(|(&a, &b)| {
                    let (positive, negative) = self.neighbor_counts(a, b);
                    (!reachable.contains(&a) || positive <= negative).then_some((a, b))
                })
                .collect();
            if invalid.is_empty() {
                break;
            }
            for (a, b) in invalid {
                self.context_a.remove(&a);
                self.context_b.remove(&b);
                removed.push((a, b));
            }
        }
        Ok(removed)
    }

    fn pairing_score(&self, a: usize, b: usize, body_score: f64) -> f64 {
        let (positive, negative) = self.neighbor_counts(a, b);
        // Laplace-smoothed call-neighborhood ratio: neutral (0.5) with no
        // evidence, strictly monotone in agreeing neighbors, anti-monotone in
        // contradictions, and strong enough (0.08 weight) to disambiguate ties
        // cleanly above the 0.01 ambiguity margin.
        let neighborhood = (positive as f64 + 0.5) / (positive as f64 + negative as f64 + 1.0);
        (0.92 * body_score + 0.08 * neighborhood).clamp(0.0, 1.0)
    }
}

// Rank the entire equal-size run before limiting expensive comparisons. The
// address tie-break makes retrieval invariant to extraction order.
fn shortlist(
    function: &FunctionInfo,
    features: &FunctionFeatures,
    others: &[FunctionInfo],
    other_features: &[FunctionFeatures],
    by_size: &[(usize, usize)],
    ignore_internal_call_symbols: bool,
) -> Vec<usize> {
    const WINDOW: usize = 256;
    const LIMIT: usize = 48;
    let count = function.instructions.len();
    let first = by_size.partition_point(|&(_, size)| size < count);
    let last = by_size.partition_point(|&(_, size)| size <= count);
    let start = first.saturating_sub(WINDOW);
    let end = last.saturating_add(WINDOW).min(by_size.len());
    let mut ranked: Vec<_> = by_size[start..end]
        .iter()
        .map(|&(i, size)| {
            (
                i,
                DiffAlgorithms::retrieval_similarity(
                    features,
                    &other_features[i],
                    ignore_internal_call_symbols,
                ),
                count.abs_diff(size),
                function
                    .basic_blocks
                    .len()
                    .abs_diff(others[i].basic_blocks.len()),
                others[i].address,
            )
        })
        .collect();
    let compare = |a: &(usize, f64, usize, usize, u64), b: &(usize, f64, usize, usize, u64)| {
        b.1.total_cmp(&a.1)
            .then(a.2.cmp(&b.2))
            .then(a.3.cmp(&b.3))
            .then(a.4.cmp(&b.4))
    };
    if ranked.len() > LIMIT {
        ranked.select_nth_unstable_by(LIMIT, compare);
        ranked.truncate(LIMIT);
    }
    ranked.sort_unstable_by(compare);
    ranked.into_iter().map(|item| item.0).collect()
}

/// True for integer constants distinctive enough to nominate cross-build
/// function counterparts (magic numbers, polynomials, protocol tags, masks),
/// excluding trivial counts, powers of two, `2^k - 1`, and small page-aligned
/// sizes that appear across unrelated functions.
fn is_distinctive_constant(v: u64) -> bool {
    v >= 0x100
        && !v.is_power_of_two()
        && !(v.wrapping_add(1)).is_power_of_two()
        && !(v.wrapping_sub(1)).is_power_of_two()
        && !(v <= 0x10000 && v.is_multiple_of(0x100))
}

/// A second retrieval route for functions that moved beyond the size window.
/// Only strings seen in at most four unmatched functions can nominate pairs;
/// final body-similarity and assignment gates remain unchanged.
struct RareStringIndex<'a> {
    postings: FxHashMap<&'a str, Vec<usize>>,
}

impl<'a> RareStringIndex<'a> {
    fn new(features: &'a [FunctionFeatures], eligible: &[(usize, usize)]) -> Self {
        const MAX_OCCURRENCES: usize = 4;
        let mut postings: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        for &(index, _) in eligible {
            for value in features[index].retrieval_strings() {
                // Very short literals are poor identity evidence even when
                // they happen to be rare in a particular pair.
                if value.len() < 6 {
                    continue;
                }
                let entries = postings.entry(value.as_str()).or_default();
                if entries.len() <= MAX_OCCURRENCES {
                    entries.push(index);
                }
            }
        }
        Self { postings }
    }

    fn shortlist(
        &self,
        function: &FunctionInfo,
        features: &FunctionFeatures,
        others: &[FunctionInfo],
        other_features: &[FunctionFeatures],
        ignore_internal_call_symbols: bool,
    ) -> Vec<usize> {
        const MAX_OCCURRENCES: usize = 4;
        const LIMIT: usize = 48;
        const MIN_MNEMONIC_OVERLAP: f64 = 0.15;
        let mut votes: FxHashMap<usize, usize> = FxHashMap::default();
        for value in features.retrieval_strings() {
            if let Some(indices) = self.postings.get(value.as_str()) {
                if indices.len() <= MAX_OCCURRENCES {
                    for &index in indices {
                        *votes.entry(index).or_insert(0) += 1;
                    }
                }
            }
        }
        let mut ranked: Vec<_> = votes
            .into_iter()
            .filter_map(|(index, votes)| {
                let overlap = DiffAlgorithms::mnemonic_overlap(features, &other_features[index]);
                (overlap >= MIN_MNEMONIC_OVERLAP).then(|| {
                    (
                        index,
                        votes,
                        DiffAlgorithms::retrieval_similarity(
                            features,
                            &other_features[index],
                            ignore_internal_call_symbols,
                        ),
                        function
                            .instructions
                            .len()
                            .abs_diff(others[index].instructions.len()),
                        others[index].address,
                    )
                })
            })
            .collect();
        ranked.sort_unstable_by(|a, b| {
            b.1.cmp(&a.1)
                .then(b.2.total_cmp(&a.2))
                .then(a.3.cmp(&b.3))
                .then(a.4.cmp(&b.4))
        });
        ranked.truncate(LIMIT);
        ranked.into_iter().map(|item| item.0).collect()
    }
}

/// Rare distinctive-constant retrieval for functions that moved beyond the
/// size window (e.g., loop unrolling or optimization-level changes).
struct RareConstantIndex {
    postings: FxHashMap<u64, Vec<usize>>,
}

impl RareConstantIndex {
    fn new(features: &[FunctionFeatures], eligible: &[(usize, usize)]) -> Self {
        const MAX_OCCURRENCES: usize = 4;
        let mut postings: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
        for &(index, _) in eligible {
            for &value in features[index].constants() {
                if value < 0x1000 || !is_distinctive_constant(value) {
                    continue;
                }
                let entries = postings.entry(value).or_default();
                if entries.len() <= MAX_OCCURRENCES {
                    entries.push(index);
                }
            }
        }
        Self { postings }
    }

    fn shortlist(
        &self,
        function: &FunctionInfo,
        features: &FunctionFeatures,
        others: &[FunctionInfo],
        other_features: &[FunctionFeatures],
        ignore_internal_call_symbols: bool,
    ) -> Vec<usize> {
        const MAX_OCCURRENCES: usize = 4;
        const LIMIT: usize = 16;
        const MIN_MNEMONIC_OVERLAP: f64 = 0.25;
        let mut votes: FxHashMap<usize, usize> = FxHashMap::default();
        for &value in features.constants() {
            if let Some(indices) = self.postings.get(&value) {
                if indices.len() <= MAX_OCCURRENCES {
                    for &index in indices {
                        *votes.entry(index).or_insert(0) += 1;
                    }
                }
            }
        }
        let mut ranked: Vec<_> = votes
            .into_iter()
            .filter_map(|(index, votes)| {
                let overlap = DiffAlgorithms::mnemonic_overlap(features, &other_features[index]);
                (overlap >= MIN_MNEMONIC_OVERLAP).then(|| {
                    (
                        index,
                        votes,
                        DiffAlgorithms::retrieval_similarity(
                            features,
                            &other_features[index],
                            ignore_internal_call_symbols,
                        ),
                        function
                            .instructions
                            .len()
                            .abs_diff(others[index].instructions.len()),
                        others[index].address,
                    )
                })
            })
            .collect();
        ranked.sort_unstable_by(|a, b| {
            b.1.cmp(&a.1)
                .then(b.2.total_cmp(&a.2))
                .then(a.3.cmp(&b.3))
                .then(a.4.cmp(&b.4))
        });
        ranked.truncate(LIMIT);
        ranked.into_iter().map(|item| item.0).collect()
    }
}

fn greedy_candidates(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    candidates.sort_by(|left, right| {
        right
            .pairing_score
            .total_cmp(&left.pairing_score)
            .then_with(|| right.similarity.total_cmp(&left.similarity))
            .then_with(|| left.a.cmp(&right.a))
            .then_with(|| left.b.cmp(&right.b))
    });
    let mut used_a = FxHashSet::default();
    let mut used_b = FxHashSet::default();
    candidates
        .into_iter()
        .filter(|candidate| {
            if used_a.contains(&candidate.a) || used_b.contains(&candidate.b) {
                false
            } else {
                used_a.insert(candidate.a);
                used_b.insert(candidate.b);
                true
            }
        })
        .collect()
}

fn annotate_ambiguity_margins(candidates: &mut [Candidate]) {
    #[derive(Clone, Copy)]
    struct TopTwo {
        first_index: usize,
        first_score: f64,
        second_score: f64,
    }
    impl Default for TopTwo {
        fn default() -> Self {
            Self {
                first_index: usize::MAX,
                first_score: f64::NEG_INFINITY,
                second_score: f64::NEG_INFINITY,
            }
        }
    }
    let update = |top: &mut TopTwo, index: usize, score: f64| {
        if score > top.first_score {
            top.second_score = top.first_score;
            top.first_score = score;
            top.first_index = index;
        } else if index != top.first_index && score > top.second_score {
            top.second_score = score;
        }
    };
    let mut by_a: FxHashMap<usize, TopTwo> = FxHashMap::default();
    let mut by_b: FxHashMap<usize, TopTwo> = FxHashMap::default();
    for (index, candidate) in candidates.iter().enumerate() {
        update(
            by_a.entry(candidate.a).or_default(),
            index,
            candidate.pairing_score,
        );
        update(
            by_b.entry(candidate.b).or_default(),
            index,
            candidate.pairing_score,
        );
    }
    for (index, candidate) in candidates.iter_mut().enumerate() {
        let alternative_for = |top: &TopTwo| {
            if top.first_index == index {
                top.second_score
            } else {
                top.first_score
            }
        };
        let alternative = [
            alternative_for(&by_a[&candidate.a]),
            alternative_for(&by_b[&candidate.b]),
        ]
        .into_iter()
        .filter(|score| score.is_finite())
        .max_by(f64::total_cmp);
        candidate.ambiguity_margin = alternative
            .map(|score| (candidate.pairing_score - score).max(0.0))
            .unwrap_or(1.0);
    }
}

/// Maximum-cardinality, maximum-weight assignment for one connected ambiguity
/// component. Qualified candidate edges outrank leaving a row unmatched; the
/// pairing score then chooses the best complete assignment. Large pathological
/// components retain a deterministic greedy fallback.
fn optimal_component(candidates: Vec<Candidate>) -> Vec<Candidate> {
    const MAX_OPTIMAL_SIDE: usize = 128;
    let mut side_a: Vec<usize> = candidates.iter().map(|candidate| candidate.a).collect();
    let mut side_b: Vec<usize> = candidates.iter().map(|candidate| candidate.b).collect();
    side_a.sort_unstable();
    side_a.dedup();
    side_b.sort_unstable();
    side_b.dedup();
    if side_a.len().max(side_b.len()) > MAX_OPTIMAL_SIDE {
        return greedy_candidates(candidates);
    }

    let index_a: FxHashMap<usize, usize> = side_a
        .iter()
        .copied()
        .enumerate()
        .map(|(index, value)| (value, index))
        .collect();
    let index_b: FxHashMap<usize, usize> = side_b
        .iter()
        .copied()
        .enumerate()
        .map(|(index, value)| (value, index))
        .collect();
    let rows = side_a.len();
    let real_columns = side_b.len();
    let columns = real_columns + rows;
    const MISSING: f64 = 1_000_000.0;
    let mut costs = vec![MISSING; rows * columns];
    let mut edge_idx = vec![None; rows * real_columns];
    for r in 0..rows {
        let row_start = r * columns;
        costs[row_start + real_columns..row_start + columns].fill(0.0);
    }
    // Pairing scores are in [0, 1]. A bonus larger than the maximum number of
    // real pairs makes one additional qualified edge worth more than every
    // possible score difference, giving cardinality strict priority.
    let cardinality_bonus = rows.min(real_columns) as f64 + 1.0;
    for (idx, candidate) in candidates.iter().enumerate() {
        let r = index_a[&candidate.a];
        let c = index_b[&candidate.b];
        costs[r * columns + c] = -(cardinality_bonus + candidate.pairing_score);
        edge_idx[r * real_columns + c] = Some(idx);
    }

    // Rectangular Hungarian algorithm for minimum cost (rows <= columns).
    let mut u = vec![0.0; rows + 1];
    let mut v = vec![0.0; columns + 1];
    let mut p = vec![0usize; columns + 1];
    let mut way = vec![0usize; columns + 1];
    let mut minv = vec![f64::INFINITY; columns + 1];
    let mut used = vec![false; columns + 1];
    for row in 1..=rows {
        p[0] = row;
        let mut column0 = 0usize;
        minv.fill(f64::INFINITY);
        used.fill(false);
        loop {
            used[column0] = true;
            let row0 = p[column0];
            let cost_row = (row0 - 1) * columns;
            let mut delta = f64::INFINITY;
            let mut column1 = 0usize;
            for column in 1..=columns {
                if used[column] {
                    continue;
                }
                let current = costs[cost_row + column - 1] - u[row0] - v[column];
                if current < minv[column] {
                    minv[column] = current;
                    way[column] = column0;
                }
                if minv[column] < delta {
                    delta = minv[column];
                    column1 = column;
                }
            }
            for column in 0..=columns {
                if used[column] {
                    u[p[column]] += delta;
                    v[column] -= delta;
                } else {
                    minv[column] -= delta;
                }
            }
            column0 = column1;
            if p[column0] == 0 {
                break;
            }
        }
        loop {
            let previous = way[column0];
            p[column0] = p[previous];
            column0 = previous;
            if column0 == 0 {
                break;
            }
        }
    }

    let mut slots: Vec<Option<Candidate>> = candidates.into_iter().map(Some).collect();
    let mut selected = Vec::new();
    for column in 1..=real_columns {
        let row = p[column];
        if row == 0 || costs[(row - 1) * columns + column - 1] >= MISSING {
            continue;
        }
        if let Some(idx) = edge_idx[(row - 1) * real_columns + column - 1] {
            if let Some(candidate) = slots[idx].take() {
                selected.push(candidate);
            }
        }
    }
    selected.sort_by_key(|candidate| (candidate.a, candidate.b));
    selected
}

/// Split the candidate graph into independent ambiguity components before
/// solving. Isolated 1-to-1 edges bypass BFS and Hungarian allocation entirely.
fn assign_candidates(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    enum Side {
        A(usize),
        B(usize),
    }

    if candidates.is_empty() {
        return Vec::new();
    }
    annotate_ambiguity_margins(&mut candidates);
    let mut by_a: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
    let mut by_b: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
    by_a.reserve(candidates.len());
    by_b.reserve(candidates.len());
    for (index, candidate) in candidates.iter().enumerate() {
        by_a.entry(candidate.a).or_default().push(index);
        by_b.entry(candidate.b).or_default().push(index);
    }
    let mut slots: Vec<Option<Candidate>> = candidates.into_iter().map(Some).collect();
    let mut visited_a = FxHashSet::default();
    let mut visited_b = FxHashSet::default();
    let mut selected = Vec::with_capacity(by_a.len().min(by_b.len()));
    for seed in 0..slots.len() {
        let Some(first) = slots[seed].as_ref() else {
            continue;
        };
        // Fast path: isolated 1-to-1 candidate needs no BFS or Hungarian solve.
        if by_a[&first.a].len() == 1 && by_b[&first.b].len() == 1 {
            if let Some(candidate) = slots[seed].take() {
                selected.push(candidate);
            }
            continue;
        }
        let mut queue = VecDeque::new();
        let mut component = Vec::new();
        if visited_a.insert(first.a) {
            queue.push_back(Side::A(first.a));
        }
        while let Some(vertex) = queue.pop_front() {
            match vertex {
                Side::A(a) => {
                    if let Some(edges) = by_a.get(&a) {
                        for &edge in edges {
                            if let Some(candidate) = slots[edge].take() {
                                if visited_b.insert(candidate.b) {
                                    queue.push_back(Side::B(candidate.b));
                                }
                                component.push(candidate);
                            }
                        }
                    }
                }
                Side::B(b) => {
                    if let Some(edges) = by_b.get(&b) {
                        for &edge in edges {
                            if let Some(candidate) = slots[edge].take() {
                                if visited_a.insert(candidate.a) {
                                    queue.push_back(Side::A(candidate.a));
                                }
                                component.push(candidate);
                            }
                        }
                    }
                }
            }
        }
        selected.extend(optimal_component(component));
    }
    selected.sort_by_key(|candidate| (candidate.a, candidate.b));
    selected
}

/// Returns true if `name` looks like an auto-generated placeholder. Keep this
/// policy in sync with the native symbol-port planner: prefixes alone are not
/// enough because an analyst name such as `sub_parse_header` is meaningful.
fn is_auto_generated_name(name: &str) -> bool {
    is_generated_function_name(name)
}

/// Identity keys for name evidence; generated names carry none. Mach-O C
/// symbols keep their leading underscore (`_main`) when only the symbol table
/// names them, while a build with debug information names the same function
/// `main`. Exactly one leading underscore is dropped unless the binary also
/// defines the shorter spelling, so two distinct functions never share a key.
fn name_keys(functions: &[FunctionInfo]) -> Vec<Option<String>> {
    let names: FxHashSet<&str> = functions.iter().map(|f| f.name.as_str()).collect();
    functions
        .iter()
        .map(|function| {
            let name = function.name.as_str();
            if is_auto_generated_name(name) {
                return None;
            }
            let key = name
                .strip_prefix('_')
                .filter(|rest| {
                    !rest.is_empty()
                        && !rest.starts_with('_')
                        && !names.contains(rest)
                        && !is_auto_generated_name(rest)
                })
                .unwrap_or(name);
            Some(key.to_string())
        })
        .collect()
}

/// Pair-independent matching features, prepared once for a retained snapshot.
/// Only unsorted inputs need a canonical copy; original order is kept for exports.
pub(crate) struct PreparedMatching {
    ordered: Option<Vec<FunctionInfo>>,
    features: Vec<FunctionFeatures>,
    md: Vec<Option<String>>,
    exact: Vec<Option<(u64, u64, usize)>>,
    exact_stripped: Vec<Option<(u64, u64, usize)>>,
    symbolized_internal_ratio: f64,
}

fn stable_str_hash(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = rustc_hash::FxHasher::default();
    s.hash(&mut hasher);
    hasher.finish()
}

impl PreparedMatching {
    pub(crate) fn new(
        functions: &[FunctionInfo],
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<Self> {
        if cancelled() {
            bail!("function preparation cancelled");
        }
        let ordered = if functions.windows(2).all(|w| w[0].address <= w[1].address) {
            None
        } else {
            let mut ordered = Vec::with_capacity(functions.len());
            for function in functions {
                if cancelled() {
                    bail!("function preparation cancelled");
                }
                ordered.push(function.clone());
            }
            ordered.sort_by_key(|f| f.address);
            Some(ordered)
        };
        let source = ordered.as_deref().unwrap_or(functions);
        type ExactKey = (u64, u64, usize);
        type PreparedRow = (
            FunctionFeatures,
            Option<String>,
            Option<ExactKey>,
            Option<ExactKey>,
        );
        // Fused single parallel pass computes features, MD-index, and both
        // standard and call-symbol-normalized exact keys without redundant
        // instruction walks or per-instruction String allocations.
        let per_func: Vec<PreparedRow> = source
            .par_iter()
            .map(|f| {
                if cancelled() {
                    bail!("function preparation cancelled");
                }
                let feat = DiffAlgorithms::function_features(f);
                let md = (f.basic_blocks.len() >= 3 && !f.instructions.is_empty())
                    .then(|| DiffAlgorithms::calculate_md_index(f));
                let cfg_h = stable_str_hash(&f.cfg_hash);
                let exact = (!f.instructions.is_empty()).then(|| {
                    (feat.exact_content_hash(), cfg_h, f.callees.len())
                });
                let exact_stripped = (!f.instructions.is_empty()).then(|| {
                    (feat.stripped_exact_content_hash(), cfg_h, f.callees.len())
                });
                Ok((feat, md, exact, exact_stripped))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut features = Vec::with_capacity(per_func.len());
        let mut md = Vec::with_capacity(per_func.len());
        let mut exact = Vec::with_capacity(per_func.len());
        let mut exact_stripped = Vec::with_capacity(per_func.len());
        for (f, m, e, es) in per_func {
            features.push(f);
            md.push(m);
            exact.push(e);
            exact_stripped.push(es);
        }

        let mut body_funcs = 0usize;
        let mut named_body_funcs = 0usize;
        for f in source {
            if f.instructions.len() >= 2 && !f.basic_blocks.is_empty() {
                body_funcs += 1;
                if !is_auto_generated_name(&f.name) {
                    named_body_funcs += 1;
                }
            }
        }
        let symbolized_internal_ratio = if body_funcs == 0 {
            0.0
        } else {
            named_body_funcs as f64 / body_funcs as f64
        };

        Ok(Self {
            ordered,
            features,
            md,
            exact,
            exact_stripped,
            symbolized_internal_ratio,
        })
    }

    pub(crate) fn functions<'a>(&'a self, original: &'a [FunctionInfo]) -> &'a [FunctionInfo] {
        self.ordered.as_deref().unwrap_or(original)
    }

    pub(crate) fn features(&self) -> &[FunctionFeatures] {
        &self.features
    }

    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        self.ordered.as_ref().map_or(0, |fs| {
            fs.capacity() * std::mem::size_of::<FunctionInfo>()
                + fs.iter()
                    .map(FunctionInfo::estimated_heap_bytes)
                    .sum::<usize>()
        }) + self.features.capacity() * std::mem::size_of::<FunctionFeatures>()
            + self
                .features
                .iter()
                .map(FunctionFeatures::estimated_heap_bytes)
                .sum::<usize>()
            + self.md.capacity() * std::mem::size_of::<Option<String>>()
            + self
                .md
                .iter()
                .flatten()
                .map(String::capacity)
                .sum::<usize>()
            + self.exact.capacity() * std::mem::size_of::<Option<(u64, u64, usize)>>()
            + self.exact_stripped.capacity() * std::mem::size_of::<Option<(u64, u64, usize)>>()
    }
}

pub struct MatchingEngine {
    confidence_threshold: f64,
    similarity_threshold: f64,
}

impl Default for MatchingEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MatchingEngine {
    pub fn new() -> Self {
        Self {
            confidence_threshold: 0.5,
            similarity_threshold: 0.6,
        }
    }

    pub fn with_thresholds(confidence: f64, similarity: f64) -> Self {
        Self {
            confidence_threshold: confidence,
            similarity_threshold: similarity,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_match(
        matches: &mut Vec<FunctionMatch>,
        used_a: &mut FxHashSet<usize>,
        used_b: &mut FxHashSet<usize>,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        idx_a: usize,
        idx_b: usize,
        similarity: f64,
        ambiguity_margin: f64,
        details: MatchDetails,
        match_type: MatchType,
    ) {
        let confidence = DiffAlgorithms::confidence_for_match(&match_type, similarity);
        let content_match =
            crate::algorithms::classify_content_match(&functions_a[idx_a], &functions_b[idx_b]);
        matches.push(FunctionMatch {
            function_a: functions_a[idx_a].slimmed_clone(),
            function_b: functions_b[idx_b].slimmed_clone(),
            similarity,
            confidence,
            ambiguity_margin,
            match_type,
            content_match,
            details,
            security: Default::default(),
        });
        used_a.insert(idx_a);
        used_b.insert(idx_b);
    }

    /// Primary matching function using native heuristics, ordered from
    /// strongest evidence to weakest.
    pub fn match_functions(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
    ) -> Result<Vec<FunctionMatch>> {
        self.match_functions_cancellable(functions_a, functions_b, &|| false)
    }

    pub fn match_functions_cancellable(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<Vec<FunctionMatch>> {
        if cancelled() {
            bail!("function matching cancelled");
        }
        let prepared_a = PreparedMatching::new(functions_a, cancelled)?;
        let prepared_b = PreparedMatching::new(functions_b, cancelled)?;
        self.match_prepared(
            functions_a,
            &prepared_a,
            functions_b,
            &prepared_b,
            cancelled,
        )
    }

    pub(crate) fn match_prepared(
        &self,
        original_a: &[FunctionInfo],
        prepared_a: &PreparedMatching,
        original_b: &[FunctionInfo],
        prepared_b: &PreparedMatching,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<Vec<FunctionMatch>> {
        if cancelled() {
            bail!("function matching cancelled");
        }
        let functions_a = prepared_a.functions(original_a);
        let functions_b = prepared_b.functions(original_b);
        let features_a = &prepared_a.features;
        let features_b = &prepared_b.features;
        let mut matches = Vec::new();
        let mut used_a = FxHashSet::default();
        let mut used_b = FxHashSet::default();

        // Minimum sizes below which a phase's key carries no signal.
        const MIN_SPP_INSTRUCTIONS: usize = 5;

        // Detect symbolized-vs-stripped pairs: when one binary carries internal
        // symbols and the other is stripped, internal CodeSymbolToken call
        // targets exist only on the symbolized side and must not penalize the
        // stripped side's exact hash, instruction overlap, or call similarity.
        let ignore_internal_call_symbols = (prepared_a.symbolized_internal_ratio >= 0.25
            && prepared_b.symbolized_internal_ratio <= 0.05)
            || (prepared_b.symbolized_internal_ratio >= 0.25
                && prepared_a.symbolized_internal_ratio <= 0.05);

        // Precompute per-function keys once instead of per-pair.
        let prime_table =
            DiffAlgorithms::build_mnemonic_prime_table_from_features(features_a, features_b);
        let md_a = &prepared_a.md;
        let md_b = &prepared_b.md;
        let spp_a: Vec<Option<u64>> = functions_a
            .par_iter()
            .zip(features_a.par_iter())
            .map(|(f, feat)| {
                (f.instructions.len() >= MIN_SPP_INSTRUCTIONS)
                    .then(|| DiffAlgorithms::calculate_small_primes_from_features(feat, &prime_table))
            })
            .collect();
        let spp_b: Vec<Option<u64>> = functions_b
            .par_iter()
            .zip(features_b.par_iter())
            .map(|(f, feat)| {
                (f.instructions.len() >= MIN_SPP_INSTRUCTIONS)
                    .then(|| DiffAlgorithms::calculate_small_primes_from_features(feat, &prime_table))
            })
            .collect();

        let exact_a = if ignore_internal_call_symbols {
            &prepared_a.exact_stripped
        } else {
            &prepared_a.exact
        };
        let exact_b = if ignore_internal_call_symbols {
            &prepared_b.exact_stripped
        } else {
            &prepared_b.exact
        };

        fn wl_key(f: &FunctionInfo) -> Option<&str> {
            const MIN_STRUCTURAL_BLOCKS: usize = 3;
            (f.basic_blocks.len() >= MIN_STRUCTURAL_BLOCKS).then_some(f.cfg_hash.as_str())
        }
        let wl_a: Vec<Option<&str>> = functions_a.iter().map(wl_key).collect();
        let wl_b: Vec<Option<&str>> = functions_b.iter().map(wl_key).collect();
        let names_a = name_keys(functions_a);
        let names_b = name_keys(functions_b);

        let mut evidence = TrustedMatchEvidence::new(functions_a, functions_b);
        // Seed unique real symbol names BEFORE exact body keys so identical
        // import/PLT stubs with distinct symbol names (e.g. `___snprintf_chk`
        // vs `___stack_chk_fail` both at GOT offset 0) never bind across names.
        evidence.seed_unique(&names_a, &names_b, cancelled)?;
        // Also exclude tiny stubs (<= 4 instructions) carrying informative
        // names from exact-body anchor seeding when their names differ.
        let stub_safe_exact = |funcs: &[FunctionInfo],
                               names: &[Option<String>],
                               exact: &[Option<(u64, u64, usize)>]| {
            exact
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    if funcs[i].instructions.len() <= 4 && names[i].is_some() {
                        None
                    } else {
                        *k
                    }
                })
                .collect::<Vec<_>>()
        };
        let seed_exact_a = stub_safe_exact(functions_a, &names_a, exact_a);
        let seed_exact_b = stub_safe_exact(functions_b, &names_b, exact_b);
        evidence.seed_unique(&seed_exact_a, &seed_exact_b, cancelled)?;
        // Recover neighborhood discrimination through tentative correspondences.
        // These influence ranking only; they never reserve an endpoint or become
        // binding identity evidence. Track newly mapped frontiers incrementally
        // instead of rescanning every bucket on each round.
        #[derive(Clone, Copy, Default)]
        struct GroupIds {
            ids: [usize; 5],
            len: u8,
        }
        impl GroupIds {
            #[inline]
            fn push(&mut self, id: usize) {
                self.ids[self.len as usize] = id;
                self.len += 1;
            }
            #[inline]
            fn as_slice(&self) -> &[usize] {
                &self.ids[..self.len as usize]
            }
            #[inline]
            fn is_empty(&self) -> bool {
                self.len == 0
            }
        }
        let mut groups_for_a = vec![GroupIds::default(); functions_a.len()];
        let mut groups_for_b = vec![GroupIds::default(); functions_b.len()];
        let mut next_group_id = 0usize;
        macro_rules! join_keys {
            ($left:expr, $right:expr) => {{
                let (mut left, mut right) = (FxHashMap::default(), FxHashMap::default());
                for (a, key) in $left.iter().enumerate() {
                    if cancelled() {
                        bail!("function matching cancelled");
                    }
                    if let Some(key) = key {
                        left.entry(key).or_insert_with(Vec::new).push(a);
                    }
                }
                for (b, key) in $right.iter().enumerate() {
                    if cancelled() {
                        bail!("function matching cancelled");
                    }
                    if let Some(key) = key {
                        right.entry(key).or_insert_with(Vec::new).push(b);
                    }
                }
                for (key, aa) in left {
                    if let Some(bb) = right.remove(key) {
                        let group_id = next_group_id;
                        next_group_id += 1;
                        for &a in &aa {
                            groups_for_a[a].push(group_id);
                        }
                        for &b in &bb {
                            groups_for_b[b].push(group_id);
                        }
                    }
                }
            }};
        }
        join_keys!(&exact_a, &exact_b);
        join_keys!(&names_a, &names_b);
        join_keys!(&wl_a, &wl_b);
        join_keys!(&md_a, &md_b);
        join_keys!(&spp_a, &spp_b);
        let share_group = |a: usize, b: usize| -> bool {
            let left = groups_for_a[a].as_slice();
            let right = groups_for_b[b].as_slice();
            let (mut i, mut j) = (0usize, 0usize);
            while i < left.len() && j < right.len() {
                match left[i].cmp(&right[j]) {
                    std::cmp::Ordering::Equal => return true,
                    std::cmp::Ordering::Less => i += 1,
                    std::cmp::Ordering::Greater => j += 1,
                }
            }
            false
        };
        let mut rejected_context = FxHashSet::default();
        let mut candidate_pool = FxHashSet::default();
        let mut body_ok_cache: FxHashMap<(usize, usize), bool> = FxHashMap::default();
        let mut frontier: Vec<(usize, usize)> =
            evidence.anchors_a.iter().map(|(&a, &b)| (a, b)).collect();
        let body_ok = |a: usize, b: usize, cache: &mut FxHashMap<(usize, usize), bool>| -> bool {
            *cache.entry((a, b)).or_insert_with(|| {
                let exact_or_name = (exact_a[a].is_some() && exact_a[a] == exact_b[b])
                    || (names_a[a].is_some() && names_a[a] == names_b[b]);
                if exact_or_name {
                    return true;
                }
                let (similarity, _) = DiffAlgorithms::compute_match_details_with_options(
                    &functions_a[a],
                    &functions_b[b],
                    &features_a[a],
                    &features_b[b],
                    ignore_internal_call_symbols,
                );
                let keyed = (md_a[a].is_some() && md_a[a] == md_b[b])
                    || (spp_a[a].is_some() && spp_a[a] == spp_b[b]);
                let threshold = if keyed {
                    self.similarity_threshold
                } else {
                    (self.similarity_threshold - 0.2).max(0.3)
                };
                similarity >= threshold
            })
        };
        loop {
            for (na, nb) in frontier.drain(..) {
                if cancelled() {
                    bail!("function matching cancelled");
                }
                for (members_a, members_b) in [
                    (
                        &evidence.caller_memberships_a[na],
                        &evidence.caller_memberships_b[nb],
                    ),
                    (
                        &evidence.callee_memberships_a[na],
                        &evidence.callee_memberships_b[nb],
                    ),
                ] {
                    if members_a.is_empty() || members_b.is_empty() {
                        continue;
                    }
                    if members_a.len().saturating_mul(members_b.len()) > 64 {
                        let mut group_to_b: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
                        for &b in members_b {
                            if evidence.anchors_b.contains_key(&b)
                                || evidence.context_b.contains_key(&b)
                                || groups_for_b[b].is_empty()
                            {
                                continue;
                            }
                            for &group_id in groups_for_b[b].as_slice() {
                                group_to_b.entry(group_id).or_default().push(b);
                            }
                        }
                        if group_to_b.is_empty() {
                            continue;
                        }
                        for &a in members_a {
                            if cancelled() {
                                bail!("function matching cancelled");
                            }
                            if evidence.anchors_a.contains_key(&a)
                                || evidence.context_a.contains_key(&a)
                                || groups_for_a[a].is_empty()
                            {
                                continue;
                            }
                            for &group_id in groups_for_a[a].as_slice() {
                                let Some(bs) = group_to_b.get(&group_id) else {
                                    continue;
                                };
                                for &b in bs {
                                    if cancelled() {
                                        bail!("function matching cancelled");
                                    }
                                    if rejected_context.contains(&(a, b))
                                        || candidate_pool.contains(&(a, b))
                                    {
                                        continue;
                                    }
                                    if body_ok(a, b, &mut body_ok_cache) {
                                        candidate_pool.insert((a, b));
                                    }
                                }
                            }
                        }
                    } else {
                        for &a in members_a {
                            if cancelled() {
                                bail!("function matching cancelled");
                            }
                            if evidence.anchors_a.contains_key(&a)
                                || evidence.context_a.contains_key(&a)
                                || groups_for_a[a].is_empty()
                            {
                                continue;
                            }
                            for &b in members_b {
                                if cancelled() {
                                    bail!("function matching cancelled");
                                }
                                if evidence.anchors_b.contains_key(&b)
                                    || evidence.context_b.contains_key(&b)
                                    || rejected_context.contains(&(a, b))
                                    || candidate_pool.contains(&(a, b))
                                    || !share_group(a, b)
                                {
                                    continue;
                                }
                                if body_ok(a, b, &mut body_ok_cache) {
                                    candidate_pool.insert((a, b));
                                }
                            }
                        }
                    }
                }
            }
            candidate_pool.retain(|&(a, b)| {
                !rejected_context.contains(&(a, b))
                    && !evidence.anchors_a.contains_key(&a)
                    && !evidence.anchors_b.contains_key(&b)
                    && !evidence.context_a.contains_key(&a)
                    && !evidence.context_b.contains_key(&b)
            });
            let mut supported = Vec::new();
            let (mut degrees_a, mut degrees_b) = (FxHashMap::default(), FxHashMap::default());
            for &(a, b) in &candidate_pool {
                if cancelled() {
                    bail!("function matching cancelled");
                }
                let (positive, negative) = evidence.neighbor_counts(a, b);
                if positive == 0 || positive <= negative {
                    continue;
                }
                supported.push((a, b));
                *degrees_a.entry(a).or_insert(0usize) += 1;
                *degrees_b.entry(b).or_insert(0usize) += 1;
            }
            let mut newly_added = Vec::new();
            let mut needs_prune = false;
            for (a, b) in supported {
                if degrees_a[&a] == 1 && degrees_b[&b] == 1 {
                    // Check reachability from the already-reachable snapshot
                    // (anchors ∪ previous context) before mutating context.
                    // In non-reciprocal graphs, a pair may have positive
                    // neighbor_counts without an incoming BFS edge in prune_context.
                    if !needs_prune {
                        let directly_reachable = evidence.caller_memberships_a[a]
                            .iter()
                            .any(|na| {
                                evidence
                                    .anchors_a
                                    .get(na)
                                    .or_else(|| evidence.context_a.get(na))
                                    .is_some_and(|nb| evidence.callers_b[*nb].contains(&b))
                            })
                            || evidence.callee_memberships_a[a].iter().any(|na| {
                                evidence
                                    .anchors_a
                                    .get(na)
                                    .or_else(|| evidence.context_a.get(na))
                                    .is_some_and(|nb| evidence.callees_b[*nb].contains(&b))
                            });
                        if !directly_reachable {
                            needs_prune = true;
                        }
                    }
                    newly_added.push((a, b));
                }
            }
            if newly_added.is_empty() {
                break;
            }
            for &(a, b) in &newly_added {
                evidence.context_a.insert(a, b);
                evidence.context_b.insert(b, a);
            }
            // Only pairs in newly_added or context neighbors of newly_added can
            // lose positive > negative on this round. Skip the full BFS when
            // all newly added pairs are directly reachable and all touched
            // context entries remain valid.
            if !needs_prune {
                for &(a, b) in &newly_added {
                    let (positive, negative) = evidence.neighbor_counts(a, b);
                    if positive <= negative {
                        needs_prune = true;
                        break;
                    }
                    for &neighbor_a in evidence.caller_memberships_a[a]
                        .iter()
                        .chain(evidence.callee_memberships_a[a].iter())
                    {
                        if let Some(&mapped_b) = evidence.context_a.get(&neighbor_a) {
                            let (pos, neg) = evidence.neighbor_counts(neighbor_a, mapped_b);
                            if pos <= neg {
                                needs_prune = true;
                                break;
                            }
                        }
                    }
                    if needs_prune {
                        break;
                    }
                    for &neighbor_b in evidence.caller_memberships_b[b]
                        .iter()
                        .chain(evidence.callee_memberships_b[b].iter())
                    {
                        if let Some(&mapped_a) = evidence.context_b.get(&neighbor_b) {
                            let (pos, neg) = evidence.neighbor_counts(mapped_a, neighbor_b);
                            if pos <= neg {
                                needs_prune = true;
                                break;
                            }
                        }
                    }
                    if needs_prune {
                        break;
                    }
                }
            }
            if needs_prune {
                let pruned = evidence.prune_context(cancelled)?;
                if !pruned.is_empty() {
                    let pruned_set: FxHashSet<(usize, usize)> = pruned.iter().copied().collect();
                    rejected_context.extend(pruned.iter().copied());
                    // Freed endpoints may have had alternative candidates skipped
                    // or evicted while they were occupied in context; re-index
                    // their currently neighbor-supported candidates.
                    for (pa, pb) in pruned {
                        if !evidence.anchors_a.contains_key(&pa)
                            && !evidence.context_a.contains_key(&pa)
                            && !groups_for_a[pa].is_empty()
                        {
                            for (neighbors_a, inverse_b) in [
                                (&evidence.callers_a[pa], &evidence.caller_memberships_b),
                                (&evidence.callees_a[pa], &evidence.callee_memberships_b),
                            ] {
                                for na in neighbors_a {
                                    if let Some(&nb) = evidence
                                        .context_a
                                        .get(na)
                                        .or_else(|| evidence.anchors_a.get(na))
                                    {
                                        for &b in &inverse_b[nb] {
                                            if !evidence.anchors_b.contains_key(&b)
                                                && !evidence.context_b.contains_key(&b)
                                                && !rejected_context.contains(&(pa, b))
                                                && !candidate_pool.contains(&(pa, b))
                                                && share_group(pa, b)
                                                && body_ok(pa, b, &mut body_ok_cache)
                                            {
                                                candidate_pool.insert((pa, b));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if !evidence.anchors_b.contains_key(&pb)
                            && !evidence.context_b.contains_key(&pb)
                            && !groups_for_b[pb].is_empty()
                        {
                            for (neighbors_b, inverse_a) in [
                                (&evidence.callers_b[pb], &evidence.caller_memberships_a),
                                (&evidence.callees_b[pb], &evidence.callee_memberships_a),
                            ] {
                                for nb in neighbors_b {
                                    if let Some(&na) = evidence
                                        .context_b
                                        .get(nb)
                                        .or_else(|| evidence.anchors_b.get(nb))
                                    {
                                        for &a in &inverse_a[na] {
                                            if !evidence.anchors_a.contains_key(&a)
                                                && !evidence.context_a.contains_key(&a)
                                                && !rejected_context.contains(&(a, pb))
                                                && !candidate_pool.contains(&(a, pb))
                                                && share_group(a, pb)
                                                && body_ok(a, pb, &mut body_ok_cache)
                                            {
                                                candidate_pool.insert((a, pb));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    frontier.extend(
                        newly_added
                            .into_iter()
                            .filter(|pair| !pruned_set.contains(pair)),
                    );
                    continue;
                }
            }
            frontier = newly_added;
        }
        // Precompute binding anchor scores in parallel once; evidence.anchors_a
        // never changes across context-rejection retries.
        let mut anchors: Vec<(usize, usize)> =
            evidence.anchors_a.iter().map(|(&a, &b)| (a, b)).collect();
        anchors.sort_unstable();
        let precomputed_anchors: Vec<(usize, usize, f64, MatchDetails, MatchType)> = anchors
            .par_iter()
            .map(|&(a, b)| {
                if cancelled() {
                    return Err(anyhow::anyhow!("function matching cancelled"));
                }
                let (similarity, details) = DiffAlgorithms::compute_match_details_with_options(
                    &functions_a[a],
                    &functions_b[b],
                    &features_a[a],
                    &features_b[b],
                    ignore_internal_call_symbols,
                );
                let kind = if exact_a[a].is_some() && exact_a[a] == exact_b[b] {
                    MatchType::Exact
                } else {
                    MatchType::Name
                };
                Ok((a, b, similarity, details, kind))
            })
            .collect::<Result<Vec<_>>>()?;

        // Assignment may reject tentative context. Retry using only surviving
        // context; this loop strictly decreases the context set on every retry.
        loop {
            matches.clear();
            used_a.clear();
            used_b.clear();
            // Reserve binding seeds before any ambiguous phase can consume them.
            for &(a, b, similarity, ref details, ref kind) in &precomputed_anchors {
                if cancelled() {
                    bail!("function matching cancelled");
                }
                Self::push_match(
                    &mut matches,
                    &mut used_a,
                    &mut used_b,
                    functions_a,
                    functions_b,
                    a,
                    b,
                    similarity,
                    1.0,
                    details.clone(),
                    kind.clone(),
                );
            }

            // 1. Exact matching: WL CFG hash + call-graph degree + instruction
            //    content hash. Structure alone is not enough for "exact" — small
            //    leaf functions with different instructions share WL hashes.
            if !self.keyed_matching_with_options(
                functions_a,
                functions_b,
                features_a,
                features_b,
                exact_a,
                exact_b,
                MatchType::Exact,
                0.0,
                ignore_internal_call_symbols,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            ) {
                bail!("function matching cancelled");
            }

            // 2. Symbol name matching (near ground truth for real symbols)
            self.name_matching(
                functions_a,
                functions_b,
                features_a,
                features_b,
                &names_a,
                &names_b,
                ignore_internal_call_symbols,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            )?;

            // 3. MD-Index matching (topological fingerprint)
            if !self.keyed_matching_with_options(
                functions_a,
                functions_b,
                features_a,
                features_b,
                md_a,
                md_b,
                MatchType::MdIndex,
                self.similarity_threshold,
                ignore_internal_call_symbols,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            ) {
                bail!("function matching cancelled");
            }

            // 4. Small primes product matching (order-independent instruction multiset)
            if !self.keyed_matching_with_options(
                functions_a,
                functions_b,
                features_a,
                features_b,
                &spp_a,
                &spp_b,
                MatchType::SmallPrimes,
                self.similarity_threshold,
                ignore_internal_call_symbols,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            ) {
                bail!("function matching cancelled");
            }

            // 5. Structural matching (WL hash equality; instructions may differ
            //    freely). Trivial CFGs share WL hashes vacuously, so require a
            //    minimum number of blocks for the hash to mean anything.
            if !self.keyed_matching_with_options(
                functions_a,
                functions_b,
                features_a,
                features_b,
                &wl_a,
                &wl_b,
                MatchType::Structural,
                (self.similarity_threshold - 0.2).max(0.3),
                ignore_internal_call_symbols,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            ) {
                bail!("function matching cancelled");
            }

            // 6. Match neighbors of binding anchors and high-confidence seeds.
            let mut visited_cg_seeds: FxHashSet<(usize, usize)> = FxHashSet::default();
            if !self.call_graph_propagation(
                functions_a,
                functions_b,
                features_a,
                features_b,
                ignore_internal_call_symbols,
                true,
                6,
                &mut visited_cg_seeds,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            ) {
                bail!("function matching cancelled");
            }

            // 6b. Unique string & unique distinctive-constant anchoring for
            //     heavily patched or cross-optimization functions whose CFG
            //     and instruction hashes diverged, followed by call-graph
            //     propagation from those new anchors before fuzzy matching.
            let before_anchors = matches.len();
            self.unique_string_matching(
                functions_a,
                functions_b,
                features_a,
                features_b,
                ignore_internal_call_symbols,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            )?;
            self.unique_constant_matching(
                functions_a,
                functions_b,
                features_a,
                features_b,
                ignore_internal_call_symbols,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            )?;
            if matches.len() > before_anchors
                && !self.call_graph_propagation(
                    functions_a,
                    functions_b,
                    features_a,
                    features_b,
                    ignore_internal_call_symbols,
                    false,
                    6,
                    &mut visited_cg_seeds,
                    &evidence,
                    &mut matches,
                    &mut used_a,
                    &mut used_b,
                    cancelled,
                )
            {
                bail!("function matching cancelled");
            }

            // 7. Fuzzy matching for whatever survives propagation
            let before_fuzzy = matches.len();
            self.fuzzy_matching(
                functions_a,
                functions_b,
                features_a,
                features_b,
                ignore_internal_call_symbols,
                &evidence,
                &mut matches,
                &mut used_a,
                &mut used_b,
                cancelled,
            )?;

            // 8. Post-fuzzy call-graph propagation: let newly discovered
            //    high-confidence fuzzy matches recover their small/unmatched
            //    callers and callees (including <5-instruction helpers).
            if matches.len() > before_fuzzy
                && !self.call_graph_propagation(
                    functions_a,
                    functions_b,
                    features_a,
                    features_b,
                    ignore_internal_call_symbols,
                    false,
                    3,
                    &mut visited_cg_seeds,
                    &evidence,
                    &mut matches,
                    &mut used_a,
                    &mut used_b,
                    cancelled,
                )
            {
                bail!("function matching cancelled");
            }

            let indices_a: FxHashMap<_, _> = functions_a
                .iter()
                .enumerate()
                .map(|(i, f)| (f.address, i))
                .collect();
            let indices_b: FxHashMap<_, _> = functions_b
                .iter()
                .enumerate()
                .map(|(i, f)| (f.address, i))
                .collect();
            let assigned: FxHashMap<_, _> = matches
                .iter()
                .map(|m| {
                    (
                        indices_a[&m.function_a.address],
                        indices_b[&m.function_b.address],
                    )
                })
                .collect();
            let rejected: Vec<_> = evidence
                .context_a
                .iter()
                .filter_map(|(&a, &b)| (assigned.get(&a) != Some(&b)).then_some((a, b)))
                .collect();
            if !rejected.is_empty() {
                for (a, b) in rejected {
                    evidence.context_a.remove(&a);
                    evidence.context_b.remove(&b);
                }
                evidence.prune_context(cancelled)?;
                continue;
            }
            // A call whose only difference is the matched callee's rendered
            // name is not a code change: one build may be stripped, or an
            // analyst may have named the function on one side only.
            let renames = crate::algorithms::callee_rename_map(&matches, functions_a, functions_b);
            let unchanged =
                crate::algorithms::unchanged_callee_names(&matches, functions_a, functions_b);
            for matched in &mut matches {
                let a = &functions_a[indices_a[&matched.function_a.address]];
                if matched.content_match != crate::types::ContentMatch::Changed {
                    // Equal under normalization, but a call now reaches a
                    // different matched function.
                    if crate::algorithms::has_retargeted_call(
                        a,
                        &functions_b[indices_b[&matched.function_b.address]],
                        &renames,
                        &unchanged,
                    ) {
                        matched.content_match = crate::types::ContentMatch::Changed;
                    }
                    continue;
                }
                let b = &functions_b[indices_b[&matched.function_b.address]];
                let translated = crate::algorithms::with_renamed_callees(a, &renames);
                if matches!(translated, std::borrow::Cow::Owned(_))
                    && crate::algorithms::classify_content_match(&translated, b)
                        != crate::types::ContentMatch::Changed
                    && !crate::algorithms::has_retargeted_call(a, b, &renames, &unchanged)
                {
                    matched.content_match = crate::types::ContentMatch::Cosmetic;
                }
            }
            for matched in &mut matches {
                let a = indices_a[&matched.function_a.address];
                let b = indices_b[&matched.function_b.address];
                let (support, contradictions) = evidence.neighbor_counts(a, b);
                matched.details.neighbor_support = support;
                matched.details.neighbor_contradictions = contradictions;
                matched.details.binding_anchor = evidence.anchors_a.get(&a) == Some(&b);
                // Exact body equality does not establish identity between duplicate
                // bodies. Keep the method score but do not report certainty on ties.
                if !matched.details.binding_anchor && matched.ambiguity_margin < 0.01 {
                    matched.confidence = matched.confidence.min(0.5);
                }
            }
            return Ok(matches);
        }
    }

    /// Name-based matching for functions with identical real (non-placeholder)
    /// symbols. A shared real symbol is near ground truth, so the similarity
    /// gate is deliberately loose: similarity indicates how much the function
    /// *changed*, it should not decide whether the match exists.
    #[allow(clippy::too_many_arguments)]
    fn name_matching(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        features_a: &[FunctionFeatures],
        features_b: &[FunctionFeatures],
        names_a: &[Option<String>],
        names_b: &[Option<String>],
        ignore_internal_call_symbols: bool,
        evidence: &TrustedMatchEvidence,
        matches: &mut Vec<FunctionMatch>,
        used_a: &mut FxHashSet<usize>,
        used_b: &mut FxHashSet<usize>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<()> {
        let mut name_map_b: FxHashMap<&str, Vec<usize>> = FxHashMap::default();

        for (i, key) in names_b.iter().enumerate() {
            if let (false, Some(key)) = (used_b.contains(&i), key) {
                name_map_b.entry(key.as_str()).or_default().push(i);
            }
        }

        let mut scored = Vec::new();
        for (idx_a, func_a) in functions_a.iter().enumerate() {
            if cancelled() {
                bail!("function matching cancelled");
            }
            if used_a.contains(&idx_a) {
                continue;
            }
            let Some(key_a) = &names_a[idx_a] else {
                continue;
            };
            if let Some(candidates) = name_map_b.get(key_a.as_str()) {
                for &idx in candidates {
                    if cancelled() {
                        bail!("function matching cancelled");
                    }
                    if !used_b.contains(&idx) && evidence.allows(idx_a, idx) {
                        let (similarity, details) =
                            DiffAlgorithms::compute_match_details_with_options(
                                func_a,
                                &functions_b[idx],
                                &features_a[idx_a],
                                &features_b[idx],
                                ignore_internal_call_symbols,
                            );
                        let body_pairing_score = DiffAlgorithms::pairing_score(
                            func_a,
                            &functions_b[idx],
                            similarity,
                            &details,
                        );
                        let pairing_score = evidence.pairing_score(idx_a, idx, body_pairing_score);
                        scored.push(Candidate {
                            a: idx_a,
                            b: idx,
                            similarity,
                            pairing_score,
                            ambiguity_margin: 0.0,
                            details,
                        });
                    }
                }
            }
        }
        for candidate in assign_candidates(scored) {
            if !used_a.contains(&candidate.a) && !used_b.contains(&candidate.b) {
                Self::push_match(
                    matches,
                    used_a,
                    used_b,
                    functions_a,
                    functions_b,
                    candidate.a,
                    candidate.b,
                    candidate.similarity,
                    candidate.ambiguity_margin,
                    candidate.details,
                    MatchType::Name,
                );
            }
        }

        Ok(())
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn keyed_matching<K: std::hash::Hash + Eq>(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        features_a: &[FunctionFeatures],
        features_b: &[FunctionFeatures],
        keys_a: &[Option<K>],
        keys_b: &[Option<K>],
        match_type: MatchType,
        min_similarity: f64,
        evidence: &TrustedMatchEvidence,
        matches: &mut Vec<FunctionMatch>,
        used_a: &mut FxHashSet<usize>,
        used_b: &mut FxHashSet<usize>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> bool {
        self.keyed_matching_with_options(
            functions_a,
            functions_b,
            features_a,
            features_b,
            keys_a,
            keys_b,
            match_type,
            min_similarity,
            false,
            evidence,
            matches,
            used_a,
            used_b,
            cancelled,
        )
    }

    /// Generic bucketed matching: functions sharing a precomputed key are
    /// candidates; the best by similarity above `min_similarity` wins.
    /// `None` keys mark functions ineligible for the phase (too small for
    /// the key to carry any signal — degenerate buckets would otherwise
    /// pair unrelated leaf functions).
    /// Used for the exact, MD-Index, small-primes-product, and WL-structural phases.
    #[allow(clippy::too_many_arguments)]
    fn keyed_matching_with_options<K: std::hash::Hash + Eq>(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        features_a: &[FunctionFeatures],
        features_b: &[FunctionFeatures],
        keys_a: &[Option<K>],
        keys_b: &[Option<K>],
        match_type: MatchType,
        min_similarity: f64,
        ignore_internal_call_symbols: bool,
        evidence: &TrustedMatchEvidence,
        matches: &mut Vec<FunctionMatch>,
        used_a: &mut FxHashSet<usize>,
        used_b: &mut FxHashSet<usize>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> bool {
        let mut buckets_a: FxHashMap<&K, Vec<usize>> = FxHashMap::default();
        for (i, key) in keys_a.iter().enumerate() {
            if let (Some(key), false) = (key, used_a.contains(&i)) {
                buckets_a.entry(key).or_default().push(i);
            }
        }
        let mut key_map_b: FxHashMap<&K, Vec<usize>> = FxHashMap::default();
        for (i, key) in keys_b.iter().enumerate() {
            if let (Some(key), false) = (key, used_b.contains(&i)) {
                key_map_b.entry(key).or_default().push(i);
            }
        }

        // Fast path for giant duplicate Exact buckets (e.g. hundreds of
        // identical stubs or sparse call chains inside a duplicate-body bucket):
        // avoid O(N^2) candidate materialization by resolving context-confirmed
        // and neighbor-supported pairs sparsely first.
        let mut work: Vec<(usize, &[usize])> = Vec::new();
        let mut fast_exact_buckets: Vec<(Vec<usize>, Vec<usize>)> = Vec::new();
        for (key, aa) in buckets_a {
            let Some(bb) = key_map_b.get(key) else {
                continue;
            };
            if match_type == MatchType::Exact && aa.len().saturating_mul(bb.len()) > 256 {
                fast_exact_buckets.push((aa, bb.clone()));
            } else {
                for a in aa {
                    work.push((a, bb.as_slice()));
                }
            }
        }
        fast_exact_buckets.sort_unstable_by_key(|(aa, bb)| (aa[0], bb[0]));

        for (aa, bb) in fast_exact_buckets {
            if cancelled() {
                return false;
            }
            let any_named = aa
                .iter()
                .any(|&a| !is_auto_generated_name(&functions_a[a].name))
                || bb
                    .iter()
                    .any(|&b| !is_auto_generated_name(&functions_b[b].name));
            if any_named {
                // Rare: if a giant exact bucket contains meaningful names, fall
                // back to normal scoring only when sizes are bounded.
                if aa.len().saturating_mul(bb.len()) <= 4096 {
                    let bb_slice = key_map_b
                        .get(keys_a[aa[0]].as_ref().unwrap())
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    for a in aa {
                        work.push((a, bb_slice));
                    }
                    continue;
                }
            }
            let (rep_sim, rep_details) = DiffAlgorithms::compute_match_details_with_options(
                &functions_a[aa[0]],
                &functions_b[bb[0]],
                &features_a[aa[0]],
                &features_b[bb[0]],
                ignore_internal_call_symbols,
            );
            let bb_set: FxHashSet<usize> = bb.iter().copied().collect();
            let mut rem_a = Vec::new();
            for &a in &aa {
                if cancelled() {
                    return false;
                }
                if let Some(&b) = evidence.context_a.get(&a) {
                    if bb_set.contains(&b)
                        && !used_a.contains(&a)
                        && !used_b.contains(&b)
                        && evidence.allows(a, b)
                    {
                        let (pos, neg) = evidence.neighbor_counts(a, b);
                        let neigh = (pos as f64 + 0.5) / (pos as f64 + neg as f64 + 1.0);
                        let margin = (0.08 * (neigh - 0.5)).max(0.0);
                        Self::push_match(
                            matches,
                            used_a,
                            used_b,
                            functions_a,
                            functions_b,
                            a,
                            b,
                            rep_sim,
                            margin,
                            rep_details.clone(),
                            MatchType::Exact,
                        );
                        continue;
                    }
                }
                if !used_a.contains(&a) {
                    rem_a.push(a);
                }
            }
            let rem_b: Vec<usize> = bb.into_iter().filter(|b| !used_b.contains(b)).collect();
            if rem_a.is_empty() || rem_b.is_empty() {
                continue;
            }
            // Sparse neighbor-supported scoring for remaining items in the bucket.
            let rem_b_set: FxHashSet<usize> = rem_b.iter().copied().collect();
            let mut sparse_pairs = FxHashSet::default();
            for &a in &rem_a {
                if cancelled() {
                    return false;
                }
                for (left, inverse) in [
                    (&evidence.callers_a[a], &evidence.caller_memberships_b),
                    (&evidence.callees_a[a], &evidence.callee_memberships_b),
                ] {
                    for neighbor in left {
                        if let Some(&mapped) = evidence
                            .context_a
                            .get(neighbor)
                            .or_else(|| evidence.anchors_a.get(neighbor))
                        {
                            for &b in &inverse[mapped] {
                                if rem_b_set.contains(&b) && evidence.allows(a, b) {
                                    sparse_pairs.insert((a, b));
                                }
                            }
                        }
                    }
                }
            }
            if !sparse_pairs.is_empty() {
                let mut sparse_cands: Vec<Candidate> = sparse_pairs
                    .into_iter()
                    .map(|(a, b)| {
                        let pairing_score = evidence.pairing_score(a, b, rep_sim);
                        Candidate {
                            a,
                            b,
                            similarity: rep_sim,
                            pairing_score,
                            ambiguity_margin: 0.0,
                            details: rep_details.clone(),
                        }
                    })
                    .collect();
                sparse_cands.sort_unstable_by_key(|c| (c.a, c.b));
                for c in assign_candidates(sparse_cands) {
                    if !used_a.contains(&c.a) && !used_b.contains(&c.b) {
                        Self::push_match(
                            matches,
                            used_a,
                            used_b,
                            functions_a,
                            functions_b,
                            c.a,
                            c.b,
                            c.similarity,
                            c.ambiguity_margin,
                            c.details,
                            MatchType::Exact,
                        );
                    }
                }
            }
            // Any remaining completely indistinguishable duplicates in this exact
            // bucket pair deterministically in address order with 0.0 margin
            // (so confidence is honestly capped at 50%).
            let tail_a: Vec<usize> = rem_a.into_iter().filter(|a| !used_a.contains(a)).collect();
            let tail_b: Vec<usize> = rem_b.into_iter().filter(|b| !used_b.contains(b)).collect();
            let ambiguous = tail_a.len() > 1 || tail_b.len() > 1;
            for (&a, &b) in tail_a.iter().zip(tail_b.iter()) {
                if evidence.allows(a, b) {
                    Self::push_match(
                        matches,
                        used_a,
                        used_b,
                        functions_a,
                        functions_b,
                        a,
                        b,
                        rep_sim,
                        if ambiguous { 0.0 } else { 1.0 },
                        rep_details.clone(),
                        MatchType::Exact,
                    );
                }
            }
        }

        // Score the full eligible bucket before assigning. Choosing the best B
        // separately for each A made results depend on extraction order: an early
        // ambiguous A could consume the only strong counterpart of a later A.
        // Global best-first assignment preserves determinism while removing that
        // directional bias.
        let scored_batches: Result<Vec<Vec<Candidate>>, ()> = work
            .par_iter()
            .map(|&(idx_a, candidates)| {
                let func_a = &functions_a[idx_a];
                let mut local = Vec::new();
                for &idx in candidates {
                    if cancelled() {
                        return Err(());
                    }
                    if !used_b.contains(&idx) && evidence.allows(idx_a, idx) {
                        // Never pair two tiny import/PLT stubs with distinct
                        // informative symbol names (e.g. `___snprintf_chk` vs
                        // `_memcpy`) purely because their 3-instruction stub
                        // code normalizes identically.
                        if match_type == MatchType::Exact
                            && func_a.instructions.len() <= 4
                            && functions_b[idx].instructions.len() <= 4
                            && !is_auto_generated_name(&func_a.name)
                            && !is_auto_generated_name(&functions_b[idx].name)
                            && func_a.name != functions_b[idx].name
                        {
                            continue;
                        }
                        let (similarity, details) =
                            DiffAlgorithms::compute_match_details_with_options(
                                func_a,
                                &functions_b[idx],
                                &features_a[idx_a],
                                &features_b[idx],
                                ignore_internal_call_symbols,
                            );
                        // Structural (WL CFG hash) equality alone can reach ~0.47
                        // purely from CFG+edge weights when both functions have
                        // the same small graph shape (even across unrelated
                        // architectures). Require nonzero instruction/block
                        // content overlap when instructions are present.
                        let structural_body_ok = match_type != MatchType::Structural
                            || func_a.instructions.is_empty()
                            || functions_b[idx].instructions.is_empty()
                            || details.instruction_similarity >= 0.10
                            || details.bb_similarity >= 0.10
                            || DiffAlgorithms::mnemonic_overlap(
                                &features_a[idx_a],
                                &features_b[idx],
                            ) >= 0.25;
                        if similarity >= min_similarity && structural_body_ok {
                            let body_pairing_score = DiffAlgorithms::pairing_score(
                                func_a,
                                &functions_b[idx],
                                similarity,
                                &details,
                            );
                            let pairing_score =
                                evidence.pairing_score(idx_a, idx, body_pairing_score);
                            local.push(Candidate {
                                a: idx_a,
                                b: idx,
                                similarity,
                                pairing_score,
                                ambiguity_margin: 0.0,
                                details,
                            });
                        }
                    }
                }
                Ok(local)
            })
            .collect();
        let Ok(scored_batches) = scored_batches else {
            return false;
        };
        let mut scored: Vec<Candidate> = scored_batches.into_iter().flatten().collect();
        scored.sort_unstable_by_key(|candidate| (candidate.a, candidate.b));
        for candidate in assign_candidates(scored) {
            if !used_a.contains(&candidate.a) && !used_b.contains(&candidate.b) {
                Self::push_match(
                    matches,
                    used_a,
                    used_b,
                    functions_a,
                    functions_b,
                    candidate.a,
                    candidate.b,
                    candidate.similarity,
                    candidate.ambiguity_margin,
                    candidate.details,
                    match_type.clone(),
                );
            }
        }
        true
    }

    /// Match unmatched functions sharing globally unique string literals (length >= 6).
    /// Counts occurrences across the entire binary so removing an already-matched
    /// function cannot manufacture uniqueness. Direction-symmetric.
    #[allow(clippy::too_many_arguments)]
    fn unique_string_matching(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        features_a: &[FunctionFeatures],
        features_b: &[FunctionFeatures],
        ignore_internal_call_symbols: bool,
        evidence: &TrustedMatchEvidence,
        matches: &mut Vec<FunctionMatch>,
        used_a: &mut FxHashSet<usize>,
        used_b: &mut FxHashSet<usize>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<()> {
        fn unique_strings(features: &[FunctionFeatures]) -> FxHashMap<&str, usize> {
            const MIN_STR_LEN: usize = 6;
            let mut counts: FxHashMap<&str, (usize, usize)> = FxHashMap::default();
            for (idx, feat) in features.iter().enumerate() {
                for s in feat.retrieval_strings() {
                    if s.len() < MIN_STR_LEN {
                        continue;
                    }
                    let entry = counts.entry(s.as_str()).or_insert((idx, 0));
                    entry.1 += 1;
                }
            }
            counts
                .into_iter()
                .filter_map(|(s, (idx, n))| (n == 1).then_some((s, idx)))
                .collect()
        }
        let uniq_a = unique_strings(features_a);
        if uniq_a.is_empty() {
            return Ok(());
        }
        let uniq_b = unique_strings(features_b);
        if uniq_b.is_empty() {
            return Ok(());
        }

        let mut pair_shared_count: FxHashMap<(usize, usize), usize> = FxHashMap::default();
        for (s, a) in uniq_a {
            if cancelled() {
                bail!("function matching cancelled");
            }
            if used_a.contains(&a) {
                continue;
            }
            if let Some(&b) = uniq_b.get(s) {
                if !used_b.contains(&b) && evidence.allows(a, b) {
                    *pair_shared_count.entry((a, b)).or_insert(0) += 1;
                }
            }
        }
        if pair_shared_count.is_empty() {
            return Ok(());
        }

        let mut candidates = Vec::new();
        for ((a, b), shared_unique) in pair_shared_count {
            if cancelled() {
                bail!("function matching cancelled");
            }
            if functions_a[a].instructions.is_empty() || functions_b[b].instructions.is_empty() {
                continue;
            }
            let (support, contradictions) = evidence.neighbor_counts(a, b);
            if contradictions > support {
                continue;
            }
            let str_jaccard = DiffAlgorithms::string_overlap(&features_a[a], &features_b[b]);
            let mnem = DiffAlgorithms::mnemonic_overlap(&features_a[a], &features_b[b]);
            let (body_sim, details) = DiffAlgorithms::compute_match_details_with_options(
                &functions_a[a],
                &functions_b[b],
                &features_a[a],
                &features_b[b],
                ignore_internal_call_symbols,
            );
            // Require either >=2 shared unique strings, or 1 shared unique
            // string with coherent string set (>= 0.5 Jaccard) and positive
            // structural/mnemonic/call/neighbor compatibility.
            let strong = (shared_unique >= 2 && (mnem >= 0.15 || support >= 1))
                || (shared_unique >= 1
                    && str_jaccard >= 0.5
                    && (mnem >= 0.15 || details.call_similarity >= 0.5 || support >= 1));
            if !strong {
                continue;
            }
            // Pair ranking prioritizes unique-string agreement + body evidence
            // while keeping reported similarity honest (blending body + string/mnemonic).
            let reported_sim = body_sim
                .max(0.5 * body_sim + 0.3 * mnem + 0.2 * str_jaccard)
                .clamp(0.0, 1.0);
            let score = (0.5 * str_jaccard + 0.3 * reported_sim + 0.2 * mnem).clamp(0.0, 1.0);
            let pairing_score = evidence.pairing_score(a, b, score);
            candidates.push(Candidate {
                a,
                b,
                similarity: reported_sim,
                pairing_score,
                ambiguity_margin: 0.0,
                details,
            });
        }
        candidates.sort_unstable_by_key(|c| (c.a, c.b));
        for c in assign_candidates(candidates) {
            if !used_a.contains(&c.a) && !used_b.contains(&c.b) {
                Self::push_match(
                    matches,
                    used_a,
                    used_b,
                    functions_a,
                    functions_b,
                    c.a,
                    c.b,
                    c.similarity,
                    c.ambiguity_margin,
                    c.details,
                    MatchType::Heuristic,
                );
            }
        }
        Ok(())
    }

    /// Match unmatched functions sharing globally unique distinctive integer
    /// constants (magic numbers, CRC polynomials, protocol tags). Direction-symmetric.
    #[allow(clippy::too_many_arguments)]
    fn unique_constant_matching(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        features_a: &[FunctionFeatures],
        features_b: &[FunctionFeatures],
        ignore_internal_call_symbols: bool,
        evidence: &TrustedMatchEvidence,
        matches: &mut Vec<FunctionMatch>,
        used_a: &mut FxHashSet<usize>,
        used_b: &mut FxHashSet<usize>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<()> {
        let unique_consts = |features: &[FunctionFeatures]| -> FxHashMap<u64, usize> {
            let mut counts: FxHashMap<u64, (usize, usize)> = FxHashMap::default();
            for (idx, feat) in features.iter().enumerate() {
                for &val in feat.constants() {
                    if !is_distinctive_constant(val) {
                        continue;
                    }
                    let entry = counts.entry(val).or_insert((idx, 0));
                    entry.1 += 1;
                }
            }
            counts
                .into_iter()
                .filter_map(|(val, (idx, n))| (n == 1).then_some((val, idx)))
                .collect()
        };
        let uniq_a = unique_consts(features_a);
        if uniq_a.is_empty() {
            return Ok(());
        }
        let uniq_b = unique_consts(features_b);
        if uniq_b.is_empty() {
            return Ok(());
        }

        let mut pair_shared: FxHashMap<(usize, usize), (usize, u64)> = FxHashMap::default();
        for (val, a) in uniq_a {
            if cancelled() {
                bail!("function matching cancelled");
            }
            if used_a.contains(&a) {
                continue;
            }
            if let Some(&b) = uniq_b.get(&val) {
                if !used_b.contains(&b) && evidence.allows(a, b) {
                    let entry = pair_shared.entry((a, b)).or_insert((0, 0));
                    entry.0 += 1;
                    entry.1 = entry.1.max(val);
                }
            }
        }
        if pair_shared.is_empty() {
            return Ok(());
        }

        let mut candidates = Vec::new();
        for ((a, b), (shared_unique, max_val)) in pair_shared {
            if cancelled() {
                bail!("function matching cancelled");
            }
            let len_a = functions_a[a].instructions.len();
            let len_b = functions_b[b].instructions.len();
            if len_a == 0 || len_b == 0 {
                continue;
            }
            // Reject pairs whose non-empty string sets are completely disjoint.
            if !features_a[a].retrieval_strings().is_empty()
                && !features_b[b].retrieval_strings().is_empty()
                && DiffAlgorithms::string_overlap(&features_a[a], &features_b[b]) == 0.0
            {
                continue;
            }
            let (support, contradictions) = evidence.neighbor_counts(a, b);
            if contradictions > support {
                continue;
            }
            let mnem = DiffAlgorithms::mnemonic_overlap(&features_a[a], &features_b[b]);
            let const_jaccard = DiffAlgorithms::constant_overlap(&features_a[a], &features_b[b]);
            let size_ratio = len_a.max(len_b) as f64 / len_a.min(len_b) as f64;
            let (body_sim, details) = DiffAlgorithms::compute_match_details_with_options(
                &functions_a[a],
                &functions_b[b],
                &features_a[a],
                &features_b[b],
                ignore_internal_call_symbols,
            );
            let strong = (shared_unique >= 2 && (mnem >= 0.20 || support >= 1) && size_ratio <= 6.0)
                || (shared_unique == 1
                    && max_val >= 0x1000
                    && mnem >= 0.35
                    && const_jaccard >= 0.25
                    && size_ratio <= 4.5);
            if !strong {
                continue;
            }
            let reported_sim = body_sim
                .max(0.5 * body_sim + 0.3 * mnem + 0.2 * const_jaccard)
                .clamp(0.0, 1.0);
            let score = (0.4 * const_jaccard + 0.35 * reported_sim + 0.25 * mnem).clamp(0.0, 1.0);
            let pairing_score = evidence.pairing_score(a, b, score);
            candidates.push(Candidate {
                a,
                b,
                similarity: reported_sim,
                pairing_score,
                ambiguity_margin: 0.0,
                details,
            });
        }
        candidates.sort_unstable_by_key(|c| (c.a, c.b));
        for c in assign_candidates(candidates) {
            if !used_a.contains(&c.a) && !used_b.contains(&c.b) {
                Self::push_match(
                    matches,
                    used_a,
                    used_b,
                    functions_a,
                    functions_b,
                    c.a,
                    c.b,
                    c.similarity,
                    c.ambiguity_margin,
                    c.details,
                    MatchType::Heuristic,
                );
            }
        }
        Ok(())
    }

    /// Compare unmatched neighbors of binding seeds, then iteratively drill
    /// down through high-confidence unambiguous matches (BinDiff/Diaphora-style
    /// call-graph propagation). Tracks accepted unambiguous matches live so
    /// neighbor support and contradictions stay accurate across stripped and
    /// cross-optimization binaries.
    #[allow(clippy::too_many_arguments)]
    fn call_graph_propagation(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        features_a: &[FunctionFeatures],
        features_b: &[FunctionFeatures],
        ignore_internal_call_symbols: bool,
        include_binding_round: bool,
        max_rounds: usize,
        visited_seeds: &mut FxHashSet<(usize, usize)>,
        evidence: &TrustedMatchEvidence,
        matches: &mut Vec<FunctionMatch>,
        used_a: &mut FxHashSet<usize>,
        used_b: &mut FxHashSet<usize>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> bool {
        let relaxed_threshold = (self.similarity_threshold - 0.25).max(0.35);
        const HIGH_CONF_MARGIN: f64 = 0.05;

        let indices_a: FxHashMap<u64, usize> = functions_a
            .iter()
            .enumerate()
            .map(|(i, f)| (f.address, i))
            .collect();
        let indices_b: FxHashMap<u64, usize> = functions_b
            .iter()
            .enumerate()
            .map(|(i, f)| (f.address, i))
            .collect();

        // Live map of unambiguous accepted matches (binding anchors + context +
        // unambiguous matches from MdIndex/SmallPrimes/Structural/String/Const/CallGraph).
        let mut live_a: FxHashMap<usize, usize> = evidence.anchors_a.clone();
        let mut live_b: FxHashMap<usize, usize> = evidence.anchors_b.clone();
        for (&a, &b) in &evidence.context_a {
            live_a.entry(a).or_insert(b);
            live_b.entry(b).or_insert(a);
        }
        let live_neighbor_counts =
            |a: usize, b: usize, la: &FxHashMap<usize, usize>, lb: &FxHashMap<usize, usize>| {
                let (mut support, mut contradiction) = (0usize, 0usize);
                for (left, right) in [
                    (&evidence.callers_a[a], &evidence.callers_b[b]),
                    (&evidence.callees_a[a], &evidence.callees_b[b]),
                ] {
                    for neighbor in left {
                        if let Some(mapped) = la.get(neighbor) {
                            if right.contains(mapped) {
                                support += 1;
                            } else {
                                contradiction += 1;
                            }
                        }
                    }
                    for neighbor in right {
                        if let Some(mapped) = lb.get(neighbor) {
                            if !left.contains(mapped) {
                                contradiction += 1;
                            }
                        }
                    }
                }
                // Self-recursion is a strong call-graph structural invariant:
                // pairing a recursive function (e.g. tree_free) with a
                // non-recursive one (e.g. ring_free) counts as a contradiction.
                let self_rec_a = evidence.callees_a[a].contains(&a);
                let self_rec_b = evidence.callees_b[b].contains(&b);
                if self_rec_a && self_rec_b {
                    support += 1;
                } else if self_rec_a != self_rec_b {
                    contradiction += 1;
                }
                (support, contradiction)
            };

        // Precompute globally unique string pairs so a weak non-unique-neighbor
        // CallGraph candidate cannot steal a function away from its exact
        // unique-string counterpart before Phase 6b runs.
        let unique_string_partner: FxHashMap<usize, usize> = if include_binding_round {
            fn uniq(features: &[FunctionFeatures]) -> FxHashMap<&str, usize> {
                let mut counts: FxHashMap<&str, (usize, usize)> = FxHashMap::default();
                for (idx, feat) in features.iter().enumerate() {
                    for s in feat.retrieval_strings() {
                        if s.len() < 6 {
                            continue;
                        }
                        let entry = counts.entry(s.as_str()).or_insert((idx, 0));
                        entry.1 += 1;
                    }
                }
                counts
                    .into_iter()
                    .filter_map(|(s, (idx, n))| (n == 1).then_some((s, idx)))
                    .collect()
            }
            let ua = uniq(features_a);
            let ub = uniq(features_b);
            let mut partners = FxHashMap::default();
            for (s, a) in ua {
                if let Some(&b) = ub.get(s) {
                    partners.insert(a, b);
                }
            }
            partners
        } else {
            FxHashMap::default()
        };
        let unique_string_partner_b: FxHashMap<usize, usize> = unique_string_partner
            .iter()
            .map(|(&a, &b)| (b, a))
            .collect();

        let sync_live = |matches: &[FunctionMatch],
                         la: &mut FxHashMap<usize, usize>,
                         lb: &mut FxHashMap<usize, usize>| {
            for m in matches {
                if m.ambiguity_margin < HIGH_CONF_MARGIN {
                    continue;
                }
                let (Some(&a), Some(&b)) = (
                    indices_a.get(&m.function_a.address),
                    indices_b.get(&m.function_b.address),
                ) else {
                    continue;
                };
                if la.contains_key(&a) || lb.contains_key(&b) {
                    continue;
                }
                if m.similarity >= 0.45 && evidence.neighbor_counts(a, b).1 == 0 {
                    la.insert(a, b);
                    lb.insert(b, a);
                }
            }
        };
        sync_live(matches, &mut live_a, &mut live_b);

        let mut worklist: Vec<(usize, usize)> = if include_binding_round {
            let mut wl: Vec<(usize, usize)> = evidence
                .anchors_a
                .iter()
                .map(|(&a, &b)| (a, b))
                .filter(|pair| !visited_seeds.contains(pair))
                .collect();
            wl.sort_unstable();
            visited_seeds.extend(wl.iter().copied());
            wl
        } else {
            Vec::new()
        };

        let start_round = if include_binding_round { 0 } else { 1 };
        for round in start_round..start_round + max_rounds {
            let allow_forced = include_binding_round && round == 0;
            if round > 0 {
                sync_live(matches, &mut live_a, &mut live_b);
                let mut next_seeds: Vec<(usize, usize)> = matches
                    .iter()
                    .filter_map(|m| {
                        let a = *indices_a.get(&m.function_a.address)?;
                        let b = *indices_b.get(&m.function_b.address)?;
                        if visited_seeds.contains(&(a, b)) {
                            return None;
                        }
                        if m.ambiguity_margin < HIGH_CONF_MARGIN {
                            return None;
                        }
                        let (sup, contra) = live_neighbor_counts(a, b, &live_a, &live_b);
                        let trusted_seed = contra == 0
                            && (m.similarity >= 0.65
                                || (m.similarity >= 0.45 && sup >= 2)
                                || (!features_a[a].retrieval_strings().is_empty()
                                    && DiffAlgorithms::string_overlap(
                                        &features_a[a],
                                        &features_b[b],
                                    ) >= 0.5));
                        trusted_seed.then_some((a, b))
                    })
                    .collect();
                if next_seeds.is_empty() {
                    break;
                }
                next_seeds.sort_unstable();
                visited_seeds.extend(next_seeds.iter().copied());
                worklist = next_seeds;
            }
            if worklist.is_empty() {
                continue;
            }

            // Deduplicate candidate pairs across all seeds first (skipping giant
            // utility hubs whose fan-out carries no disambiguation signal), then
            // score them in parallel with Rayon.
            const MAX_HUB_CROSS_PRODUCT: usize = 2500;
            let mut pair_unique_flag: FxHashMap<(usize, usize), bool> = FxHashMap::default();
            for &(anchor_a, anchor_b) in &worklist {
                if cancelled() {
                    return false;
                }
                let neighborhoods = [
                    (&evidence.callees_a[anchor_a], &evidence.callees_b[anchor_b]),
                    (&evidence.callers_a[anchor_a], &evidence.callers_b[anchor_b]),
                ];

                for (neighbors_a, neighbors_b) in neighborhoods {
                    let cand_a: Vec<usize> = neighbors_a
                        .iter()
                        .copied()
                        .filter(|i| !used_a.contains(i))
                        .collect();
                    let cand_b: Vec<usize> = neighbors_b
                        .iter()
                        .copied()
                        .filter(|i| !used_b.contains(i))
                        .collect();

                    if cand_a.is_empty()
                        || cand_b.is_empty()
                        || cand_a.len().saturating_mul(cand_b.len()) > MAX_HUB_CROSS_PRODUCT
                    {
                        continue;
                    }
                    let unique_neighbor = cand_a.len() == 1 && cand_b.len() == 1;
                    for &ia in &cand_a {
                        for &ib in &cand_b {
                            if !evidence.allows(ia, ib) {
                                continue;
                            }
                            let entry = pair_unique_flag.entry((ia, ib)).or_insert(false);
                            *entry |= unique_neighbor;
                        }
                    }
                }
            }

            let work_pairs: Vec<((usize, usize), bool)> = pair_unique_flag.into_iter().collect();
            let scored_res: Result<Vec<Option<(Candidate, bool)>>, ()> = work_pairs
                .par_iter()
                .map(|&((ia, ib), unique_neighbor)| {
                    if cancelled() {
                        return Err(());
                    }
                    let (similarity, details) = DiffAlgorithms::compute_match_details_with_options(
                        &functions_a[ia],
                        &functions_b[ib],
                        &features_a[ia],
                        &features_b[ib],
                        ignore_internal_call_symbols,
                    );
                    let has_long_str_a = features_a[ia]
                        .retrieval_strings()
                        .iter()
                        .any(|s| s.len() >= 6);
                    let has_long_str_b = features_b[ib]
                        .retrieval_strings()
                        .iter()
                        .any(|s| s.len() >= 6);
                    let disjoint_strings = has_long_str_a
                        && has_long_str_b
                        && DiffAlgorithms::string_overlap(&features_a[ia], &features_b[ib]) == 0.0;
                    let (live_sup, live_contra) = live_neighbor_counts(ia, ib, &live_a, &live_b);
                    let self_rec_mismatch =
                        evidence.callees_a[ia].contains(&ia) != evidence.callees_b[ib].contains(&ib);
                    if self_rec_mismatch && similarity < 0.50 {
                        return Ok(None);
                    }
                    let mnem = DiffAlgorithms::mnemonic_overlap(&features_a[ia], &features_b[ib]);
                    let len_a = functions_a[ia].instructions.len();
                    let len_b = functions_b[ib].instructions.len();
                    let size_ratio = if len_a > 0 && len_b > 0 {
                        len_a.max(len_b) as f64 / len_a.min(len_b) as f64
                    } else {
                        f64::INFINITY
                    };

                    // Structure alone needs two independent matched neighbors
                    // that agree, none that disagree, and some shared body
                    // content. One witness cannot tell a patched function from
                    // a replaced one.
                    let structurally_forced = allow_forced
                        && similarity < relaxed_threshold
                        && unique_neighbor
                        && !disjoint_strings
                        && similarity > 0.0
                        && DiffAlgorithms::instruction_content_overlap_with_options(
                            &features_a[ia],
                            &features_b[ib],
                            ignore_internal_call_symbols,
                        ) > 0.0
                        && {
                            let (support, contradictions) = evidence.neighbor_counts(ia, ib);
                            support >= 2 && contradictions == 0
                        };
                    // Cross-optimization / patched unique-neighbor rescue:
                    // when a function is the sole unmatched neighbor of a
                    // trusted seed with zero contradictions and strong mnemonic
                    // or multi-neighbor agreement, accept even if register
                    // reallocation lowered exact-instruction overlap.
                    let unique_neighbor_rescue = unique_neighbor
                        && !disjoint_strings
                        && live_sup >= 1
                        && live_contra == 0
                        && ((mnem >= 0.45 && size_ratio <= 4.0)
                            || (live_sup >= 2 && mnem >= 0.30 && size_ratio <= 5.0));

                    // Do not let a weak non-unique-neighbor CallGraph guess
                    // steal a function whose globally unique string points to a
                    // different unmatched counterpart.
                    let steals_unique_string = !unique_neighbor
                        && similarity < self.similarity_threshold
                        && (unique_string_partner
                            .get(&ia)
                            .is_some_and(|&pb| pb != ib && !used_b.contains(&pb))
                            || unique_string_partner_b
                                .get(&ib)
                                .is_some_and(|&pa| pa != ia && !used_a.contains(&pa)));
                    if steals_unique_string {
                        return Ok(None);
                    }

                    // Guard against pairing unrelated functions with disjoint
                    // string literals on a weak body score.
                    let effective_threshold = if disjoint_strings {
                        self.similarity_threshold
                    } else {
                        relaxed_threshold
                    };
                    if similarity >= effective_threshold
                        || structurally_forced
                        || unique_neighbor_rescue
                    {
                        let body_pairing_score = DiffAlgorithms::pairing_score(
                            &functions_a[ia],
                            &functions_b[ib],
                            similarity,
                            &details,
                        );
                        let neigh = (live_sup as f64 + 0.5)
                            / (live_sup as f64 + live_contra as f64 + 1.0);
                        let mut pairing_score =
                            (0.92 * body_pairing_score + 0.08 * neigh).clamp(0.0, 1.0);
                        if disjoint_strings {
                            pairing_score *= 0.85;
                        }
                        Ok(Some((
                            Candidate {
                                a: ia,
                                b: ib,
                                similarity,
                                pairing_score,
                                ambiguity_margin: 0.0,
                                details,
                            },
                            structurally_forced,
                        )))
                    } else {
                        Ok(None)
                    }
                })
                .collect();
            let Ok(scored_list) = scored_res else {
                return false;
            };
            let mut candidates = Vec::new();
            let mut forced = FxHashSet::default();
            for (cand, is_forced) in scored_list.into_iter().flatten() {
                if is_forced {
                    forced.insert((cand.a, cand.b));
                }
                candidates.push(cand);
            }
            candidates.sort_by_key(|candidate| (candidate.a, candidate.b));
            let accepted = assign_candidates(candidates);
            if accepted.is_empty() && round > 0 {
                break;
            }
            for candidate in accepted {
                if cancelled() {
                    return false;
                }
                let structurally_forced = forced.contains(&(candidate.a, candidate.b));
                Self::push_match(
                    matches,
                    used_a,
                    used_b,
                    functions_a,
                    functions_b,
                    candidate.a,
                    candidate.b,
                    candidate.similarity,
                    candidate.ambiguity_margin,
                    candidate.details,
                    MatchType::CallGraph,
                );
                if structurally_forced {
                    // Identity rests on call-graph position, not on the body.
                    // Present it as a review-level correspondence.
                    if let Some(last) = matches.last_mut() {
                        last.confidence = last.confidence.min(0.5);
                    }
                }
            }
        }
        true
    }

    /// Fuzzy matching for remaining functions, blending primary and comprehensive similarity
    #[allow(clippy::too_many_arguments)]
    fn fuzzy_matching(
        &self,
        functions_a: &[FunctionInfo],
        functions_b: &[FunctionInfo],
        features_a: &[FunctionFeatures],
        features_b: &[FunctionFeatures],
        ignore_internal_call_symbols: bool,
        evidence: &TrustedMatchEvidence,
        matches: &mut Vec<FunctionMatch>,
        used_a: &mut FxHashSet<usize>,
        used_b: &mut FxHashSet<usize>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<()> {
        if cancelled() {
            bail!("function matching cancelled");
        }
        // Tiny functions carry too little signal for fuzzy matching; they are
        // only matched by exact/name/call-graph evidence. For larger functions,
        // run expensive metrics only against the closest size/shape candidates.
        const MIN_FUZZY_INSTRUCTIONS: usize = 5;
        let sizes = |functions: &[FunctionInfo], used: &FxHashSet<usize>| {
            let mut result: Vec<_> = functions
                .iter()
                .enumerate()
                .filter(|(i, f)| {
                    !used.contains(i) && f.instructions.len() >= MIN_FUZZY_INSTRUCTIONS
                })
                .map(|(i, f)| (i, f.instructions.len()))
                .collect();
            result.sort_by_key(|&(i, count)| (count, functions[i].address));
            result
        };
        let a_by_size = sizes(functions_a, used_a);
        let b_by_size = sizes(functions_b, used_b);
        let rare_a = RareStringIndex::new(features_a, &a_by_size);
        let rare_b = RareStringIndex::new(features_b, &b_by_size);
        let const_a = RareConstantIndex::new(features_a, &a_by_size);
        let const_b = RareConstantIndex::new(features_b, &b_by_size);
        // Union both retrieval directions, so a crowded bucket on one side
        // cannot alone hide a strong counterpart retrieved from the other.
        let forward: Vec<Vec<_>> = a_by_size
            .par_iter()
            .map(|&(a, _)| {
                if cancelled() {
                    return Vec::new();
                }
                let mut candidates = shortlist(
                    &functions_a[a],
                    &features_a[a],
                    functions_b,
                    features_b,
                    &b_by_size,
                    ignore_internal_call_symbols,
                );
                candidates.extend(rare_b.shortlist(
                    &functions_a[a],
                    &features_a[a],
                    functions_b,
                    features_b,
                    ignore_internal_call_symbols,
                ));
                candidates.extend(const_b.shortlist(
                    &functions_a[a],
                    &features_a[a],
                    functions_b,
                    features_b,
                    ignore_internal_call_symbols,
                ));
                candidates.into_iter().map(|b| (a, b)).collect()
            })
            .collect();
        let reverse: Vec<Vec<_>> = b_by_size
            .par_iter()
            .map(|&(b, _)| {
                if cancelled() {
                    return Vec::new();
                }
                let mut candidates = shortlist(
                    &functions_b[b],
                    &features_b[b],
                    functions_a,
                    features_a,
                    &a_by_size,
                    ignore_internal_call_symbols,
                );
                candidates.extend(rare_a.shortlist(
                    &functions_b[b],
                    &features_b[b],
                    functions_a,
                    features_a,
                    ignore_internal_call_symbols,
                ));
                candidates.extend(const_a.shortlist(
                    &functions_b[b],
                    &features_b[b],
                    functions_a,
                    features_a,
                    ignore_internal_call_symbols,
                ));
                candidates.into_iter().map(|a| (a, b)).collect()
            })
            .collect();
        if cancelled() {
            bail!("function matching cancelled");
        }
        let pairs: FxHashSet<_> = forward.into_iter().chain(reverse).flatten().collect();
        let candidates: Vec<_> = pairs.into_iter().collect();
        let candidates: Vec<_> = candidates
            .par_iter()
            .filter_map(|&(idx_a, idx_b)| {
                if cancelled() || !evidence.allows(idx_a, idx_b) {
                    return None;
                }
                let func_a = &functions_a[idx_a];
                let func_b = &functions_b[idx_b];
                let (primary, details) = DiffAlgorithms::compute_match_details_with_options(
                    func_a,
                    func_b,
                    &features_a[idx_a],
                    &features_b[idx_b],
                    ignore_internal_call_symbols,
                );
                // Derive the minimum comprehensive score required to pass both
                // the similarity and Heuristic confidence gates, and prune
                // before running the quadratic instruction-sequence DP.
                let min_sim_for_conf = ((self.confidence_threshold - 0.35) / 0.45).max(0.0);
                let required_sim = self.similarity_threshold.max(min_sim_for_conf);
                let min_comprehensive = ((required_sim - primary * 0.6) / 0.4).max(0.0);
                if min_comprehensive > 1.0 {
                    return None;
                }
                let comprehensive = DiffAlgorithms::comprehensive_similarity_bounded(
                    func_a,
                    func_b,
                    &features_a[idx_a],
                    &features_b[idx_b],
                    min_comprehensive,
                    ignore_internal_call_symbols,
                )?;
                let similarity = (primary * 0.6 + comprehensive * 0.4).clamp(0.0, 1.0);
                if similarity < self.similarity_threshold
                    || DiffAlgorithms::confidence_for_match(&MatchType::Heuristic, similarity)
                        < self.confidence_threshold
                {
                    return None;
                }
                let body_score =
                    DiffAlgorithms::pairing_score(func_a, func_b, similarity, &details);
                Some(Candidate {
                    a: idx_a,
                    b: idx_b,
                    similarity,
                    pairing_score: evidence.pairing_score(idx_a, idx_b, body_score),
                    ambiguity_margin: 0.0,
                    details,
                })
            })
            .collect();
        if cancelled() {
            bail!("function matching cancelled");
        }

        for candidate in assign_candidates(candidates) {
            if !used_a.contains(&candidate.a) && !used_b.contains(&candidate.b) {
                Self::push_match(
                    matches,
                    used_a,
                    used_b,
                    functions_a,
                    functions_b,
                    candidate.a,
                    candidate.b,
                    candidate.similarity,
                    candidate.ambiguity_margin,
                    candidate.details,
                    MatchType::Heuristic,
                );
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BasicBlockInfo, InstructionInfo};

    fn spp_function(name: &str, address: u64, immediate: &str) -> FunctionInfo {
        let instructions: Vec<InstructionInfo> = ["mov", "add", "xor", "cmp", "ret"]
            .into_iter()
            .enumerate()
            .map(|(index, mnemonic)| InstructionInfo {
                address: address + index as u64,
                mnemonic: mnemonic.into(),
                operands: if index == 0 {
                    vec![immediate.into()]
                } else {
                    Vec::new()
                },
                length: 1,
                ..Default::default()
            })
            .collect();
        FunctionInfo {
            name: name.into(),
            address,
            size: instructions.len() as u64,
            basic_blocks: vec![BasicBlockInfo {
                address,
                size: instructions.len() as u64,
                instructions: instructions.clone(),
                instruction_count: instructions.len(),
                ..Default::default()
            }],
            instructions,
            instruction_count: 5,
            ..Default::default()
        }
    }

    #[test]
    fn mach_o_underscore_matches_debug_name_without_merging_distinct_functions() {
        let function = |name: &str| FunctionInfo {
            name: name.into(),
            ..Default::default()
        };
        let keys = name_keys(&[
            function("_main"),
            function("main_loop"),
            function("sub_1000"),
        ]);
        assert_eq!(keys[0].as_deref(), Some("main"));
        assert_eq!(keys[1].as_deref(), Some("main_loop"));
        assert_eq!(keys[2], None);
        // Both spellings defined in one binary are different functions.
        let keys = name_keys(&[function("_init"), function("init"), function("__cxa")]);
        assert_eq!(keys[0].as_deref(), Some("_init"));
        assert_eq!(keys[1].as_deref(), Some("init"));
        assert_eq!(keys[2].as_deref(), Some("__cxa"));
    }

    #[test]
    fn generated_name_policy_preserves_analyst_names() {
        assert!(is_auto_generated_name("sub_1000"));
        assert!(is_auto_generated_name("FUN_ABCDEF"));
        assert!(is_auto_generated_name("nullsub_3"));
        assert!(is_auto_generated_name("fcn.00401000"));
        assert!(is_auto_generated_name("j__memcpy"));
        assert!(!is_auto_generated_name("sub_parse_header"));
        assert!(!is_auto_generated_name("parse_header"));
    }

    #[test]
    fn keyed_matching_assigns_best_pairs_globally() {
        let function = |name: &str, address: u64| FunctionInfo {
            name: name.into(),
            address,
            ..Default::default()
        };
        let a = vec![function("fo", 0x1000), function("foo", 0x2000)];
        let b = vec![function("foo", 0x3000), function("fox", 0x4000)];
        let keys_a = vec![Some(1u8), Some(1u8)];
        let keys_b = vec![Some(1u8), Some(1u8)];
        let features_a: Vec<_> = a.iter().map(DiffAlgorithms::function_features).collect();
        let features_b: Vec<_> = b.iter().map(DiffAlgorithms::function_features).collect();
        let evidence = TrustedMatchEvidence::new(&a, &b);
        let mut matches = Vec::new();
        let mut used_a = FxHashSet::default();
        let mut used_b = FxHashSet::default();

        assert!(MatchingEngine::new().keyed_matching(
            &a,
            &b,
            &features_a,
            &features_b,
            &keys_a,
            &keys_b,
            MatchType::Structural,
            0.0,
            &evidence,
            &mut matches,
            &mut used_a,
            &mut used_b,
            &|| false,
        ));
        assert!(matches
            .iter()
            .any(|m| { m.function_a.address == 0x2000 && m.function_b.address == 0x3000 }));
        assert!(matches
            .iter()
            .any(|m| { m.function_a.address == 0x1000 && m.function_b.address == 0x4000 }));
    }

    #[test]
    fn ambiguity_component_uses_maximum_weight_assignment() {
        let candidate = |a, b, score| Candidate {
            a,
            b,
            similarity: score,
            pairing_score: score,
            ambiguity_margin: 0.0,
            details: MatchDetails::default(),
        };
        let selected = assign_candidates(vec![
            candidate(0, 0, 0.90),
            candidate(0, 1, 0.80),
            candidate(1, 0, 0.80),
            candidate(1, 1, 0.10),
        ]);
        let pairs: Vec<_> = selected
            .iter()
            .map(|candidate| (candidate.a, candidate.b))
            .collect();
        assert_eq!(pairs, vec![(0, 1), (1, 0)]);

        let reversed = assign_candidates(
            selected
                .into_iter()
                .map(|candidate| Candidate {
                    a: candidate.b,
                    b: candidate.a,
                    ..candidate
                })
                .collect(),
        );
        let reversed_pairs: Vec<_> = reversed
            .iter()
            .map(|candidate| (candidate.a, candidate.b))
            .collect();
        assert_eq!(reversed_pairs, vec![(0, 1), (1, 0)]);
    }

    #[test]
    fn ambiguity_component_prioritizes_cardinality_over_one_strong_edge() {
        let candidate = |a, b, score| Candidate {
            a,
            b,
            similarity: score,
            pairing_score: score,
            ambiguity_margin: 0.0,
            details: MatchDetails::default(),
        };
        let selected = assign_candidates(vec![
            candidate(0, 0, 1.0),
            candidate(0, 1, 0.0),
            candidate(1, 0, 0.0),
        ]);
        let pairs: Vec<_> = selected
            .iter()
            .map(|candidate| (candidate.a, candidate.b))
            .collect();
        assert_eq!(pairs, vec![(0, 1), (1, 0)]);
    }

    type LatticeChain = (
        Vec<FunctionInfo>,
        Vec<FunctionInfo>,
        Vec<Option<u8>>,
        Vec<Option<u8>>,
    );

    fn lattice_chain() -> LatticeChain {
        let function = |address, callers: Vec<u64>, callees: Vec<u64>| FunctionInfo {
            address,
            callers,
            callees,
            ..Default::default()
        };
        let a = vec![
            function(0x1000, vec![], vec![0x1100]),
            function(0x1100, vec![0x1000], vec![0x1200]),
            function(0x1200, vec![0x1100], vec![]),
        ];
        let b = vec![
            function(0x2000, vec![], vec![0x2100]),
            function(0x2100, vec![0x2000], vec![0x2200]),
            function(0x2200, vec![0x2100], vec![]),
        ];
        (
            a,
            b,
            vec![Some(0), Some(1), Some(1)],
            vec![Some(0), Some(1), Some(1)],
        )
    }

    #[test]
    fn context_pruning_removes_contradictions_and_unsupported_dependents() {
        let (mut a, b, ka, kb) = lattice_chain();
        // The second tentative pair contradicts a new unmatched call edge.
        let anchor_address = a[0].address;
        a[1].callees.push(anchor_address);
        let child_address = a[2].address;
        a[1].callers.push(child_address);
        let parent_address = a[1].address;
        a[2].callees.push(parent_address);
        a[0].callers.push(parent_address);
        let mut e = TrustedMatchEvidence::new(&a, &b);
        e.seed_unique(&ka, &kb, &|| false).unwrap();
        e.context_a.extend([(1, 1), (2, 2)]);
        e.context_b.extend([(1, 1), (2, 2)]);
        assert_eq!(e.prune_context(&|| false).unwrap().len(), 2);
        assert!(e.context_a.is_empty());
        assert!(e.context_b.is_empty());
        assert_eq!(e.anchors_a.len(), 1);
    }

    #[test]
    fn tentative_context_discriminates_neighbors_without_binding_endpoints() {
        let (a, b, ka, kb) = lattice_chain();
        let mut evidence = TrustedMatchEvidence::new(&a, &b);
        evidence.seed_unique(&ka, &kb, &|| false).unwrap();
        assert_eq!(evidence.neighbor_counts(2, 2), (0, 0));
        evidence.context_a.insert(1, 1);
        evidence.context_b.insert(1, 1);
        assert_eq!(evidence.neighbor_counts(2, 2), (1, 0));
        assert!(evidence.allows(1, 2));
        assert!(evidence.allows(2, 1));
        assert_eq!(evidence.anchors_a.len(), 1);
        assert!(evidence.pairing_score(2, 2, 1.0) > evidence.pairing_score(2, 1, 1.0));
    }

    #[test]
    fn indexed_neighbor_candidates_equal_exhaustive_positive_support() {
        let functions = |base: u64, seed: usize| {
            (0..12)
                .map(|i| FunctionInfo {
                    address: base + i as u64,
                    // Intentionally nonreciprocal caller and callee lists.
                    callers: (0..12)
                        .filter(|&j| (i * 17 + j * 11 + seed) % 7 < 2)
                        .map(|j| base + j as u64)
                        .collect(),
                    callees: (0..12)
                        .filter(|&j| (i * 13 + j * 19 + seed) % 9 < 2)
                        .map(|j| base + j as u64)
                        .collect(),
                    ..Default::default()
                })
                .collect::<Vec<_>>()
        };
        for seed in 0..16 {
            let a = functions(0x1000, seed);
            let b = functions(0x2000, seed + 3);
            let mut evidence = TrustedMatchEvidence::new(&a, &b);
            evidence.anchors_a.extend([(0, 0), (1, 1)]);
            evidence.anchors_b.extend([(0, 0), (1, 1)]);
            evidence.context_a.extend([(2, 3), (3, 2)]);
            evidence.context_b.extend([(3, 2), (2, 3)]);
            for (aa, bb) in [
                ((0..12).collect::<Vec<_>>(), (0..12).collect::<Vec<_>>()),
                (vec![4, 6, 8, 10], vec![5, 7, 9, 11]),
            ] {
                let actual: FxHashSet<_> = evidence
                    .neighbor_supported_pairs(&aa, &bb, &|| false)
                    .unwrap()
                    .into_iter()
                    .collect();
                let expected: FxHashSet<_> = aa
                    .iter()
                    .flat_map(|&a| bb.iter().map(move |&b| (a, b)))
                    .filter(|&(a, b)| evidence.neighbor_counts(a, b).0 > 0)
                    .collect();
                assert_eq!(actual, expected, "seed {seed}");
            }
        }
    }

    #[test]
    fn duplicate_buckets_remain_uncertain_and_seeds_are_binding() {
        let (a, b, ka, kb) = lattice_chain();
        let mut evidence = TrustedMatchEvidence::new(&a, &b);
        evidence.seed_unique(&ka, &kb, &|| false).unwrap();
        evidence.seed_unique(&ka, &kb, &|| false).unwrap();
        assert_eq!(evidence.anchors_a.len(), 1);
        assert!(evidence.allows(0, 0));
        assert!(!evidence.allows(0, 1));
        assert!(!evidence.allows(1, 0));
        assert!(evidence.allows(1, 2));
        assert!(evidence.pairing_score(1, 1, 1.0) > evidence.pairing_score(1, 2, 1.0));
        // A speculative match at node 1 cannot recursively validate node 2.
        assert_eq!(evidence.neighbor_counts(2, 2), (0, 0));
    }

    #[test]
    fn complete_seed_set_includes_contradictions_even_for_anchors() {
        let (mut a, b, _, _) = lattice_chain();
        a[1].callees.clear();
        a[2].callers.clear();
        let keys = vec![Some(0), Some(1), Some(2)];
        let mut evidence = TrustedMatchEvidence::new(&a, &b);
        evidence.seed_unique(&keys, &keys, &|| false).unwrap();
        assert_eq!(evidence.neighbor_counts(1, 1), (1, 1));
        let mut reversed = TrustedMatchEvidence::new(&b, &a);
        reversed.seed_unique(&keys, &keys, &|| false).unwrap();
        assert_eq!(reversed.neighbor_counts(1, 1), (1, 1));
    }

    #[test]
    fn cancellation_precedes_feature_extraction() {
        let engine = MatchingEngine::new();
        assert!(engine
            .match_functions_cancellable(&[FunctionInfo::default()], &[], &|| true)
            .is_err());
    }

    #[test]
    fn keyed_assignment_cannot_override_binding_anchors() {
        let a = vec![
            spp_function("alpha", 0x1000, "1"),
            spp_function("beta", 0x1100, "2"),
        ];
        let b = vec![
            spp_function("alpha", 0x2000, "2"),
            spp_function("beta", 0x2100, "1"),
        ];
        let names = vec![Some("alpha"), Some("beta")];
        let keys = vec![Some(1u8), Some(1u8)];
        let mut evidence = TrustedMatchEvidence::new(&a, &b);
        evidence.seed_unique(&names, &names, &|| false).unwrap();
        let fa: Vec<_> = a.iter().map(DiffAlgorithms::function_features).collect();
        let fb: Vec<_> = b.iter().map(DiffAlgorithms::function_features).collect();
        let mut matches = vec![];
        assert!(MatchingEngine::new().keyed_matching(
            &a,
            &b,
            &fa,
            &fb,
            &keys,
            &keys,
            MatchType::MdIndex,
            0.0,
            &evidence,
            &mut matches,
            &mut FxHashSet::default(),
            &mut FxHashSet::default(),
            &|| false
        ));
        assert_eq!(matches.len(), 2);
        assert!(matches
            .iter()
            .all(|m| m.function_a.name == m.function_b.name));
    }

    #[test]
    fn fuzzy_retrieval_scores_late_equal_size_candidates_and_survives_permutation() {
        let target = spp_function("sub_1000", 0x1000, "777");
        let mut others: Vec<_> = (0..600)
            .map(|i| spp_function(&format!("sub_{:x}", 0x2000 + i), 0x2000 + i, "1"))
            .collect();
        others.push(spp_function("sub_9000", 0x9000, "777"));
        let feature = DiffAlgorithms::function_features(&target);
        let retrieve = |functions: &[FunctionInfo]| {
            let features: Vec<_> = functions
                .iter()
                .map(DiffAlgorithms::function_features)
                .collect();
            let mut sizes: Vec<_> = functions
                .iter()
                .enumerate()
                .map(|(i, f)| (i, f.instructions.len()))
                .collect();
            sizes.sort_by_key(|&(i, size)| (size, functions[i].address));
            shortlist(&target, &feature, functions, &features, &sizes, false)
                .into_iter()
                .map(|i| functions[i].address)
                .collect::<Vec<_>>()
        };
        let forward = retrieve(&others);
        assert_eq!(forward[0], 0x9000);
        others.reverse();
        assert_eq!(forward, retrieve(&others));
    }

    #[test]
    fn fuzzy_retrieval_recovers_rare_string_pair_outside_size_window() {
        let function = |address: u64, count: usize, mnemonic: &str, marker: bool| {
            let instructions: Vec<_> = (0..count)
                .map(|i| InstructionInfo {
                    address: address + i as u64,
                    mnemonic: mnemonic.into(),
                    operands: vec![i.to_string()],
                    length: 1,
                    ..Default::default()
                })
                .collect();
            FunctionInfo {
                name: format!("sub_{address:x}"),
                address,
                size: count as u64,
                basic_blocks: vec![BasicBlockInfo {
                    address,
                    size: count as u64,
                    instructions: instructions.clone(),
                    instruction_count: count,
                    mnemonic_hash: mnemonic.into(),
                    ..Default::default()
                }],
                instructions,
                instruction_count: count,
                strings: if marker {
                    vec!["unique protocol marker".into()]
                } else {
                    Vec::new()
                },
                ..Default::default()
            }
        };
        let target_a = function(0x1000, 50, "mov", true);
        let mut target_b = function(0x900000, 65, "mov", true);
        target_b.instructions[50..]
            .iter_mut()
            .for_each(|instruction| {
                instruction.mnemonic = "nop".into();
                instruction.operands.clear();
            });
        target_b.basic_blocks[0].instructions = target_b.instructions.clone();
        let mut a = vec![target_a];
        let mut b = vec![target_b];
        for i in 0..257 {
            let count = 51 + i % 14;
            a.push(function(0x10000 + i as u64 * 0x100, count, "xor", false));
            b.push(function(0x30000 + i as u64 * 0x100, count, "sub", false));
        }
        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        assert!(matches
            .iter()
            .any(|m| { m.function_a.address == 0x1000 && m.function_b.address == 0x900000 }));
        let reversed = MatchingEngine::new().match_functions(&b, &a).unwrap();
        assert!(reversed
            .iter()
            .any(|m| { m.function_a.address == 0x900000 && m.function_b.address == 0x1000 }));

        // The string only nominates a candidate; unrelated bodies still fail
        // the existing similarity gate.
        let mut unrelated = b.clone();
        for instruction in &mut unrelated[0].instructions {
            instruction.mnemonic = "sub".into();
        }
        unrelated[0].basic_blocks[0].instructions = unrelated[0].instructions.clone();
        unrelated[0].basic_blocks[0].mnemonic_hash = "sub".into();
        let rejected = MatchingEngine::new()
            .match_functions(&a, &unrelated)
            .unwrap();
        assert!(!rejected
            .iter()
            .any(|m| { m.function_a.address == 0x1000 && m.function_b.address == 0x900000 }));
    }

    #[test]
    fn duplicate_exact_bodies_are_not_reported_as_certain_identity() {
        let a = vec![
            spp_function("sub_1000", 0x1000, "1"),
            spp_function("sub_1100", 0x1100, "1"),
        ];
        let b = vec![
            spp_function("sub_2000", 0x2000, "1"),
            spp_function("sub_2100", 0x2100, "1"),
        ];
        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        assert_eq!(matches.len(), 2);
        assert!(matches
            .iter()
            .all(|m| m.confidence <= 0.5 && !m.details.binding_anchor));
    }

    #[test]
    fn duplicate_assignment_is_independent_of_extraction_order() {
        let a = vec![
            spp_function("sub_1000", 0x1000, "1"),
            spp_function("sub_1100", 0x1100, "1"),
        ];
        let mut b = vec![
            spp_function("sub_2000", 0x2000, "1"),
            spp_function("sub_2100", 0x2100, "1"),
        ];
        let pairs = |b: &[FunctionInfo]| {
            MatchingEngine::new()
                .match_functions(&a, b)
                .unwrap()
                .iter()
                .map(|m| (m.function_a.address, m.function_b.address))
                .collect::<Vec<_>>()
        };
        let expected = pairs(&b);
        b.reverse();
        assert_eq!(expected, pairs(&b));
    }

    #[test]
    fn unique_names_are_reserved_before_duplicate_body_assignment() {
        let a = vec![
            spp_function("alpha", 0x1000, "1"),
            spp_function("beta", 0x1100, "1"),
        ];
        let b = vec![
            spp_function("beta", 0x2000, "1"),
            spp_function("alpha", 0x2100, "1"),
        ];
        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        assert_eq!(matches.len(), 2);
        assert!(matches
            .iter()
            .all(|m| m.function_a.name == m.function_b.name && m.details.binding_anchor));
    }

    #[test]
    fn assignment_reports_local_ambiguity_margin() {
        let candidate = |b, score| Candidate {
            a: 0,
            b,
            similarity: score,
            pairing_score: score,
            ambiguity_margin: 0.0,
            details: MatchDetails::default(),
        };
        let selected = assign_candidates(vec![candidate(0, 0.9), candidate(1, 0.8)]);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].b, 0);
        assert!((selected[0].ambiguity_margin - 0.1).abs() < 1e-9);
    }

    #[test]
    fn small_primes_operand_change_is_not_identical() {
        let mut a = vec![spp_function("sub_1000", 0x1000, "1")];
        let mut b = vec![spp_function("sub_2000", 0x2000, "2")];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].match_type, MatchType::SmallPrimes);
        assert!(matches[0].similarity < 0.999);
        assert!(matches[0].confidence < 0.90);
    }

    /// Build caller -> target -> callee, where caller and callee are unique
    /// exact anchors and the target body changed heavily between builds.
    fn patched_neighborhood(
        base: u64,
        target_mnemonics: &[&str],
        target_blocks: usize,
        with_callee: bool,
    ) -> Vec<FunctionInfo> {
        let body = |name: &str, address: u64, mnemonics: &[&str], blocks: usize| {
            let instructions: Vec<InstructionInfo> = mnemonics
                .iter()
                .map(|mnemonic| InstructionInfo {
                    mnemonic: (*mnemonic).into(),
                    operands: vec!["x0".into()],
                    ..Default::default()
                })
                .collect();
            let per_block = instructions.len().div_ceil(blocks);
            let basic_blocks = instructions
                .chunks(per_block)
                .enumerate()
                .map(|(index, chunk)| BasicBlockInfo {
                    address: address + 0x10 * index as u64,
                    instructions: chunk.to_vec(),
                    edges: if (index + 1) * per_block < instructions.len() {
                        vec![address + 0x10 * (index as u64 + 1)]
                    } else {
                        Vec::new()
                    },
                    ..Default::default()
                })
                .collect();
            FunctionInfo {
                name: name.into(),
                address,
                basic_blocks,
                ..Default::default()
            }
        };
        let (caller, target, callee) = (base, base + 0x1000, base + 0x2000);
        let mut functions = vec![
            body(
                &format!("sub_{caller:x}"),
                caller,
                &["stp", "mov", "bl", "ldr", "eor", "ldp", "ret"],
                1,
            ),
            body(
                &format!("sub_{target:x}"),
                target,
                target_mnemonics,
                target_blocks,
            ),
        ];
        functions[0].callees = vec![target];
        functions[1].callers = vec![caller];
        if with_callee {
            let mut leaf = body(
                &format!("sub_{callee:x}"),
                callee,
                &["sub", "orr", "lsl", "asr", "ret"],
                1,
            );
            leaf.callers = vec![target];
            functions[1].callees = vec![callee];
            functions.push(leaf);
        }
        crate::BinaryDiffEngine::preprocess_functions(&mut functions);
        functions
    }

    #[test]
    fn unique_call_graph_position_matches_a_heavily_patched_function() {
        let vulnerable = ["sub", "stp", "str", "ldr", "bl", "ldrb", "ret"];
        let patched = [
            "sub", "stp", "str", "ldr", "cmp", "b.ls", "adrp", "ldr", "bl", "mov", "b", "ldr",
            "bl", "ldrb", "stur", "b", "ldur", "ldp", "add", "ret",
        ];
        let a = patched_neighborhood(0x1000_0000, &vulnerable, 1, true);
        let b = patched_neighborhood(0x2000_0000, &patched, 5, true);
        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        let target = matches
            .iter()
            .find(|matched| matched.function_a.address == 0x1000_1000)
            .expect("two agreeing anchors must pair the unique neighbor");
        assert_eq!(target.function_b.address, 0x2000_1000);
        assert_eq!(target.match_type, MatchType::CallGraph);
        assert!(target.similarity < 0.35);
        assert!(target.confidence <= 0.5);

        // With only the caller as a witness, a replaced function at the same
        // call site cannot be told apart from a patched one.
        let a = patched_neighborhood(0x1000_0000, &vulnerable, 1, false);
        let b = patched_neighborhood(0x2000_0000, &patched, 5, false);
        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        assert!(matches
            .iter()
            .all(|matched| matched.function_a.address != 0x1000_1000));
    }

    #[test]
    fn incremental_context_prunes_non_reciprocal_unreachable_pairs() {
        // Incomplete analysis can leave a caller edge on a duplicate callee
        // without the matching callee edge on the anchor. prune_context walks
        // anchor callers/callees, so incremental refinement must not keep an
        // unreachable tentative correspondence.
        let mut a = vec![
            spp_function("anchor", 0x1000, "9"),
            spp_function("sub_1100", 0x1100, "1"),
            spp_function("sub_1101", 0x1101, "1"),
            spp_function("sub_1200", 0x1200, "2"),
            spp_function("sub_1201", 0x1201, "2"),
        ];
        let mut b = vec![
            spp_function("anchor", 0x2000, "9"),
            spp_function("sub_2100", 0x2100, "1"),
            spp_function("sub_2101", 0x2101, "1"),
            spp_function("sub_2200", 0x2200, "2"),
            spp_function("sub_2201", 0x2201, "2"),
        ];
        // Duplicate call-graph degrees so none of the sub_* functions is a
        // unique exact anchor; only `anchor` is seeded. Give sub_1100/sub_2100
        // a one-way caller link to `anchor` (anchor has no outgoing callee edge)
        // and reciprocal edges to sub_1200/sub_2200.
        a[1].callers = vec![0x1000];
        a[1].callees = vec![0x1200];
        a[2].callers = vec![0x1201];
        a[2].callees = vec![0x1201];
        a[3].callers = vec![0x1100];
        a[4].callers = vec![0x1101];
        b[1].callers = vec![0x2000];
        b[1].callees = vec![0x2200];
        b[2].callers = vec![0x2201];
        b[2].callees = vec![0x2201];
        b[3].callers = vec![0x2100];
        b[4].callers = vec![0x2101];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        // Because the anchor edge is non-reciprocal, (sub_1100, sub_2100) is
        // pruned from tentative context and sub_1200 receives zero support.
        let leaf = matches
            .iter()
            .find(|m| m.function_a.address == 0x1200)
            .expect("leaf matched");
        assert_eq!(leaf.details.neighbor_support, 0);
    }

    #[test]
    fn duplicate_callee_edges_do_not_block_unique_neighbor_propagation() {
        let mut a = vec![
            spp_function("anchor", 0x1000, "9"),
            spp_function("sub_1100", 0x1100, "1"),
        ];
        let mut b = vec![
            spp_function("anchor", 0x2000, "9"),
            spp_function("sub_2100", 0x2100, "1"),
        ];
        // Rewrite sub_2100's body heavily so only structurally-forced
        // call-graph propagation can pair it.
        b[1].instructions.clear();
        b[1].instructions.push(InstructionInfo {
            address: 0x2100,
            mnemonic: "ret".into(),
            operands: vec![],
            operand_types: vec![],
            bytes: vec![0xc3],
            length: 1,
        });
        // Duplicate callee/caller entries (as from multiple call sites).
        a[0].callees = vec![0x1100, 0x1100];
        a[1].callers = vec![0x1000, 0x1000];
        b[0].callees = vec![0x2100, 0x2100];
        b[1].callers = vec![0x2000, 0x2000];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        let paired = matches
            .iter()
            .find(|m| m.function_a.address == 0x1100 && m.function_b.address == 0x2100);
        assert!(
            paired.is_some(),
            "unique neighbor should still match despite duplicate call-site edges"
        );
    }

    #[test]
    fn adding_incoming_caller_does_not_break_exact_anchor() {
        let mut a = vec![
            spp_function("sub_1000", 0x1000, "1"),
            spp_function("sub_1100", 0x1100, "2"),
        ];
        let mut b = vec![
            spp_function("sub_2000", 0x2000, "1"),
            spp_function("sub_2100", 0x2100, "2"),
            spp_function("sub_2200", 0x2200, "3"),
        ];
        // sub_1000/sub_2000 have identical bodies, but sub_2000 gained an extra caller.
        a[0].callers = vec![0x1100];
        a[1].callees = vec![0x1000];
        b[0].callers = vec![0x2100, 0x2200];
        b[1].callees = vec![0x2000];
        b[2].callees = vec![0x2000];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        let target = matches
            .iter()
            .find(|m| m.function_a.address == 0x1000)
            .expect("exact body must still match");
        assert_eq!(target.function_b.address, 0x2000);
        assert_eq!(target.match_type, MatchType::Exact);
        assert!(target.details.binding_anchor);
    }

    #[test]
    fn multipass_call_graph_propagation_drills_down_from_high_confidence_matches() {
        // Stripped caller matches via SmallPrimes (operand changed slightly, so
        // NOT an Exact/Name binding anchor), then call-graph propagation drills
        // down to match its heavily modified callee.
        let mut caller_a = spp_function("sub_1000", 0x1000, "10");
        let mut caller_b = spp_function("sub_2000", 0x2000, "11");
        let mut callee_a = spp_function("sub_1100", 0x1100, "99");
        let mut callee_b = spp_function("sub_2100", 0x2100, "99");
        // Modify callee_b so it falls below the 0.60 fuzzy/SPP threshold (~0.45)
        // but stays above the 0.35 call-graph relaxed threshold.
        callee_b.instructions[1].mnemonic = "sub".into();
        callee_b.instructions[2].mnemonic = "orr".into();
        callee_b.basic_blocks[0].instructions = callee_b.instructions.clone();
        caller_a.callees = vec![0x1100];
        callee_a.callers = vec![0x1000];
        caller_b.callees = vec![0x2100];
        callee_b.callers = vec![0x2000];
        let mut a = vec![caller_a, callee_a];
        let mut b = vec![caller_b, callee_b];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        let callee_match = matches
            .iter()
            .find(|m| m.function_a.address == 0x1100)
            .expect("multi-pass propagation should match callee of high-confidence match");
        assert_eq!(callee_match.function_b.address, 0x2100);
        assert_eq!(callee_match.match_type, MatchType::CallGraph);
    }

    #[test]
    fn named_callee_identity_outweighs_raw_callee_count() {
        let make = |addr: u64, callees: &[&str]| {
            let instructions: Vec<InstructionInfo> = callees
                .iter()
                .enumerate()
                .map(|(i, target)| InstructionInfo {
                    address: addr + i as u64,
                    mnemonic: "bl".into(),
                    operands: vec![(*target).into()],
                    operand_types: vec![67],
                    length: 4,
                    ..Default::default()
                })
                .collect();
            FunctionInfo {
                name: format!("sub_{addr:x}"),
                address: addr,
                basic_blocks: vec![BasicBlockInfo {
                    address: addr,
                    instructions: instructions.clone(),
                    ..Default::default()
                }],
                instructions,
                callees: vec![0x1, 0x2],
                ..Default::default()
            }
        };
        let a = make(0x1000, &["_memcpy", "_malloc"]);
        let same_imports = make(0x2000, &["_memcpy", "_malloc"]);
        let diff_imports = make(0x3000, &["_printf", "_exit"]);
        let (sim_same, det_same) = DiffAlgorithms::compute_match_details(&a, &same_imports);
        let (sim_diff, det_diff) = DiffAlgorithms::compute_match_details(&a, &diff_imports);
        assert!(det_same.call_similarity > det_diff.call_similarity);
        assert!(sim_same > sim_diff);
    }

    #[test]
    fn structural_phase_rejects_zero_instruction_overlap() {
        // Two 3-block diamond CFGs with completely disjoint instruction sets
        // (e.g. x86-64 vs ARM64) share a WL CFG hash but must not be paired by
        // Structural matching.
        let diamond = |addr: u64, mnemonics: [&str; 3]| {
            let blocks: Vec<BasicBlockInfo> = (0..3)
                .map(|i| {
                    let baddr = addr + i as u64 * 0x10;
                    let ins = InstructionInfo {
                        address: baddr,
                        mnemonic: mnemonics[i].into(),
                        operands: vec!["r0".into()],
                        length: 4,
                        ..Default::default()
                    };
                    BasicBlockInfo {
                        address: baddr,
                        size: 4,
                        instructions: vec![ins],
                        edges: match i {
                            0 => vec![addr + 0x10, addr + 0x20],
                            1 => vec![addr + 0x20],
                            _ => vec![],
                        },
                        instruction_count: 1,
                        ..Default::default()
                    }
                })
                .collect();
            FunctionInfo {
                name: format!("sub_{addr:x}"),
                address: addr,
                basic_blocks: blocks,
                ..Default::default()
            }
        };
        let mut a = vec![diamond(0x1000, ["cmp", "mov", "xor"])];
        let mut b = vec![diamond(0x2000, ["cbz", "stp", "eor"])];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);
        assert_eq!(a[0].cfg_hash, b[0].cfg_hash);
        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        assert!(
            matches.is_empty(),
            "unrelated bodies with matching 3-block CFG must not pair: {matches:?}"
        );
    }

    #[test]
    fn symbolized_vs_stripped_internal_code_symbols_do_not_penalize_exact_matches() {
        // Binary A is symbolized (internal helper calls + tail-calls carry
        // CodeSymbolToken = 64); Binary B is stripped (`sub_<addr>`). All
        // internal functions must still match cleanly via Exact.
        let make_func = |name: &str, addr: u64, call_target: &str, tail_target: &str| {
            let instructions = vec![
                InstructionInfo {
                    address: addr,
                    mnemonic: "bl".into(),
                    operands: vec![call_target.into()],
                    operand_types: vec![64],
                    length: 4,
                    ..Default::default()
                },
                InstructionInfo {
                    address: addr + 4,
                    mnemonic: "b".into(),
                    operands: vec![tail_target.into()],
                    operand_types: vec![64],
                    length: 4,
                    ..Default::default()
                },
            ];
            FunctionInfo {
                name: name.into(),
                address: addr,
                basic_blocks: vec![BasicBlockInfo {
                    address: addr,
                    instructions: instructions.clone(),
                    ..Default::default()
                }],
                instructions,
                callees: vec![addr + 0x100, addr + 0x200],
                ..Default::default()
            }
        };
        let mut a = vec![
            make_func("dispatch_packet", 0x1000, "validate_hdr", "process_body"),
            spp_function("validate_hdr", 0x1100, "10"),
            spp_function("process_body", 0x1200, "20"),
            spp_function("helper_extra", 0x1300, "30"),
        ];
        let mut b = vec![
            make_func("sub_2000", 0x2000, "sub_2100", "sub_2200"),
            spp_function("sub_2100", 0x2100, "10"),
            spp_function("sub_2200", 0x2200, "20"),
            spp_function("sub_2300", 0x2300, "30"),
        ];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        assert_eq!(matches.len(), 4);
        let dispatch = matches
            .iter()
            .find(|m| m.function_a.address == 0x1000)
            .expect("symbolized caller must match stripped caller");
        assert_eq!(dispatch.function_b.address, 0x2000);
        assert_eq!(dispatch.match_type, MatchType::Exact);
        assert!((dispatch.similarity - 1.0).abs() < 1e-9);
    }

    #[test]
    fn identical_import_stubs_match_by_symbol_name_not_got_offset_zero() {
        // Two 3-instruction GOT stubs with identical normalized bodies at
        // offset 0 (`___snprintf_chk` in A, `___stack_chk_fail` in B) must NOT
        // bind across distinct names; `___stack_chk_fail` must match itself.
        let stub = |name: &str, addr: u64, has_offset: bool| {
            let ldr_ops = if has_offset {
                vec!["x16".into(), "[".into(), "x16".into(), "#".into(), "0x28".into(), "]".into()]
            } else {
                vec!["x16".into(), "[".into(), "x16".into(), "]".into()]
            };
            let ldr_types = if has_offset {
                vec![3, 39, 3, 0, 68, 39]
            } else {
                vec![3, 39, 3, 39]
            };
            let instructions = vec![
                InstructionInfo {
                    address: addr,
                    mnemonic: "adrp".into(),
                    operands: vec!["x16".into(), "<page>".into()],
                    operand_types: vec![3, 5],
                    length: 4,
                    ..Default::default()
                },
                InstructionInfo {
                    address: addr + 4,
                    mnemonic: "ldr".into(),
                    operands: ldr_ops,
                    operand_types: ldr_types,
                    length: 4,
                    ..Default::default()
                },
                InstructionInfo {
                    address: addr + 8,
                    mnemonic: "br".into(),
                    operands: vec!["x16".into()],
                    operand_types: vec![3],
                    length: 4,
                    ..Default::default()
                },
            ];
            FunctionInfo {
                name: name.into(),
                address: addr,
                basic_blocks: vec![BasicBlockInfo {
                    address: addr,
                    instructions: instructions.clone(),
                    ..Default::default()
                }],
                instructions,
                ..Default::default()
            }
        };
        let mut a = vec![
            stub("___snprintf_chk", 0x1000, false),
            stub("___stack_chk_fail", 0x1010, true),
        ];
        let mut b = vec![
            stub("___stack_chk_fail", 0x2000, false),
            stub("_snprintf", 0x2010, true),
        ];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        let stack_chk = matches
            .iter()
            .find(|m| m.function_a.name == "___stack_chk_fail")
            .expect("___stack_chk_fail must match by name");
        assert_eq!(stack_chk.function_b.name, "___stack_chk_fail");
        assert_eq!(stack_chk.match_type, MatchType::Name);
        assert!(
            matches
                .iter()
                .all(|m| !(m.function_a.name == "___snprintf_chk"
                    && m.function_b.name == "___stack_chk_fail")),
            "distinct stubs must not be paired by exact offset-0 body"
        );
    }

    #[test]
    fn unique_strings_and_distinctive_constants_anchor_cross_optimization_pairs() {
        let make = |addr: u64, mnemonics: &[&str], imm: Option<&str>, s: Option<&str>| {
            let instructions: Vec<InstructionInfo> = mnemonics
                .iter()
                .enumerate()
                .map(|(i, m)| InstructionInfo {
                    address: addr + i as u64 * 4,
                    mnemonic: (*m).into(),
                    operands: if i == 0 {
                        imm.map(|v| vec!["w8".into(), v.into()]).unwrap_or_default()
                    } else {
                        vec!["w0".into()]
                    },
                    operand_types: if i == 0 && imm.is_some() {
                        vec![3, 4]
                    } else {
                        vec![3]
                    },
                    length: 4,
                    ..Default::default()
                })
                .collect();
            FunctionInfo {
                name: format!("sub_{addr:x}"),
                address: addr,
                basic_blocks: vec![BasicBlockInfo {
                    address: addr,
                    instructions: instructions.clone(),
                    ..Default::default()
                }],
                instructions,
                strings: s.map(|v| vec![v.into()]).unwrap_or_default(),
                ..Default::default()
            }
        };
        // Simulate O0 (extra stack spills/loads) vs O2 (compact):
        // 1. Unique string pair
        // 2. Unique distinctive constant pair (0x8320 / CRC32 polynomial half)
        let mut a = vec![
            make(
                0x1000,
                &["stp", "str", "ldr", "str", "ldr", "cmp", "b.ne", "bl", "ret"],
                None,
                Some("auth_token_mismatch"),
            ),
            make(
                0x1100,
                &["mov", "str", "ldr", "eor", "lsr", "and", "str", "ldr", "ret"],
                Some("0x8320"),
                None,
            ),
        ];
        let mut b = vec![
            make(
                0x2000,
                &["cmp", "b.ne", "bl", "ret"],
                None,
                Some("auth_token_mismatch"),
            ),
            make(
                0x2100,
                &["mov", "eor", "lsr", "and", "ret"],
                Some("0x8320"),
                None,
            ),
        ];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let forward = MatchingEngine::new().match_functions(&a, &b).unwrap();
        let reverse = MatchingEngine::new().match_functions(&b, &a).unwrap();
        assert_eq!(forward.len(), 2);
        assert!(forward
            .iter()
            .any(|m| (m.function_a.address, m.function_b.address) == (0x1000, 0x2000)));
        assert!(forward
            .iter()
            .any(|m| (m.function_a.address, m.function_b.address) == (0x1100, 0x2100)));
        assert_eq!(reverse.len(), 2);
        assert!(reverse
            .iter()
            .any(|m| (m.function_a.address, m.function_b.address) == (0x2000, 0x1000)));
        assert!(reverse
            .iter()
            .any(|m| (m.function_a.address, m.function_b.address) == (0x2100, 0x1100)));
    }

    #[test]
    fn call_graph_rejects_self_recursion_mismatch_and_disjoint_strings_on_weak_matches() {
        let mut main_a = spp_function("main", 0x1000, "1");
        let mut main_b = spp_function("main", 0x2000, "1");
        let mut free_a = spp_function("free", 0x1050, "2");
        let mut free_b = spp_function("free", 0x2050, "2");

        // Recursive tree_free vs non-recursive ring_free with weak body overlap.
        let mut tree_a = spp_function("sub_1100", 0x1100, "3");
        let mut ring_b = spp_function("sub_2100", 0x2100, "4");
        ring_b.instructions[1].mnemonic = "sub".into();
        ring_b.instructions[2].mnemonic = "orr".into();
        ring_b.basic_blocks[0].instructions = ring_b.instructions.clone();
        tree_a.callers = vec![0x1000, 0x1100];
        tree_a.callees = vec![0x1050, 0x1100];
        ring_b.callers = vec![0x2000];
        ring_b.callees = vec![0x2050];

        // Disjoint meaningful strings with weak body overlap.
        let mut legacy_a = spp_function("sub_1200", 0x1200, "5");
        let mut audit_b = spp_function("sub_2200", 0x2200, "6");
        audit_b.instructions[1].mnemonic = "sub".into();
        audit_b.instructions[2].mnemonic = "orr".into();
        audit_b.basic_blocks[0].instructions = audit_b.instructions.clone();
        legacy_a.strings = vec!["legacy_v0_handshake".into()];
        audit_b.strings = vec!["v1_extended_audit_denied".into()];
        legacy_a.callers = vec![0x1000];
        legacy_a.callees = vec![0x1050];
        audit_b.callers = vec![0x2000];
        audit_b.callees = vec![0x2050];

        main_a.callees = vec![0x1100, 0x1200];
        free_a.callers = vec![0x1100, 0x1200];
        main_b.callees = vec![0x2100, 0x2200];
        free_b.callers = vec![0x2100, 0x2200];

        let mut a = vec![main_a, free_a, tree_a, legacy_a];
        let mut b = vec![main_b, free_b, ring_b, audit_b];
        crate::BinaryDiffEngine::preprocess_functions(&mut a);
        crate::BinaryDiffEngine::preprocess_functions(&mut b);

        let matches = MatchingEngine::new().match_functions(&a, &b).unwrap();
        assert!(
            matches
                .iter()
                .all(|m| !(m.function_a.address == 0x1100 && m.function_b.address == 0x2100)),
            "recursive function must not weakly pair with non-recursive function"
        );
        assert!(
            matches
                .iter()
                .all(|m| !(m.function_a.address == 0x1200 && m.function_b.address == 0x2200)),
            "disjoint meaningful strings must not weakly pair via CallGraph"
        );
    }

    #[test]
    fn single_guard_patch_preserves_resilient_edge_topology_similarity() {
        // A 6-block CFG where a security patch inserts one guard block in front
        // of block 1. Blending 0-round and 1-round topology histograms must
        // retain substantial edge similarity instead of collapsing to 0.0.
        let bb = |addr: u64, edges: Vec<u64>| BasicBlockInfo {
            address: addr,
            edges,
            instructions: vec![InstructionInfo {
                address: addr,
                mnemonic: "nop".into(),
                length: 4,
                ..Default::default()
            }],
            instruction_count: 1,
            ..Default::default()
        };
        let mut a = FunctionInfo {
            address: 0x1000,
            basic_blocks: vec![
                bb(0x1000, vec![0x1010, 0x1050]),
                bb(0x1010, vec![0x1020, 0x1030]),
                bb(0x1020, vec![0x1040]),
                bb(0x1030, vec![0x1040]),
                bb(0x1040, vec![0x1050]),
                bb(0x1050, vec![]),
            ],
            ..Default::default()
        };
        let mut b = FunctionInfo {
            address: 0x2000,
            basic_blocks: vec![
                bb(0x2000, vec![0x2008, 0x2050]),
                bb(0x2008, vec![0x2010, 0x2050]), // inserted guard block
                bb(0x2010, vec![0x2020, 0x2030]),
                bb(0x2020, vec![0x2040]),
                bb(0x2030, vec![0x2040]),
                bb(0x2040, vec![0x2050]),
                bb(0x2050, vec![]),
            ],
            ..Default::default()
        };
        crate::BinaryDiffEngine::preprocess_functions(std::slice::from_mut(&mut a));
        crate::BinaryDiffEngine::preprocess_functions(std::slice::from_mut(&mut b));
        let (_, details) = DiffAlgorithms::compute_match_details(&a, &b);
        assert!(
            details.edge_similarity >= 0.25,
            "1-block guard patch should retain nonzero edge similarity (old 2-round WL collapsed to 0.0), got {}",
            details.edge_similarity
        );
    }
}

//! Security-relevance triage for the whole diff.
//!
//! This is intentionally an evidence lattice, not a vulnerability oracle. It
//! joins independent patch-delta facts, then runs a bounded call-neighborhood
//! fixed point. Only direct evidence propagates, only into another changed/new
//! function with a direct patch mechanic, and propagated evidence cannot
//! propagate again.

use crate::algorithms::{
    callee_rename_map, is_call_mnemonic, normalized_instruction_content_with_context,
    with_renamed_callees,
};
use crate::types::{
    ContentMatch, FunctionInfo, FunctionMatch, SecurityAssessment, SecurityFacts,
    SecurityRelevanceState,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::collections::BTreeSet;

pub struct DiffSecurityAssessments {
    pub added: FxHashMap<u64, SecurityAssessment>,
    pub removed: FxHashMap<u64, SecurityAssessment>,
}

#[derive(Clone)]
struct Node {
    address: u64,
    facts: SecurityFacts,
    direct_facts: SecurityFacts,
    evidence: BTreeSet<String>,
    counter: BTreeSet<String>,
    neighbors: Vec<usize>,
    propagated: bool,
    match_index: Option<usize>,
}

const AUTH: &[&str] = &[
    "auth",
    "password",
    "credential",
    "login",
    "advertis",
    "selected type",
    "security type",
    "vnc",
    "srp",
    "rsa",
];
const STATE: &[&str] = &[
    "state",
    "status",
    "step",
    "continu",
    "transition",
    "phase",
    "dispatch",
    "handle",
    "mechanism",
    "advertis",
    "selected type",
    "security type",
];
const ERROR: &[&str] = &[
    "error",
    "success",
    "fail",
    "reject",
    "invalid",
    "denied",
    "not advertised",
    "close connection",
    "return code",
    "result",
];
const EXTERNAL: &[&str] = &[
    "client",
    "server",
    "viewer",
    "message",
    "packet",
    "frame",
    "network",
    "socket",
    "recv",
    "request",
    "response",
    "netbuffer",
    "remote",
];
const IDENTITY: &[&str] = &[
    "uid",
    "gid",
    "root",
    "user",
    "identity",
    "credential",
    "privilege",
    "authority",
    "sandbox",
    "audit token",
    "entitlement",
    "getuid",
    "geteuid",
    "setuid",
    "seteuid",
    "setreuid",
    "setresuid",
    "getgid",
    "getegid",
    "setgid",
    "setegid",
    "chroot",
];
const CAPABILITY: &[&str] = &[
    "file", "read", "write", "create", "execute", "command", "launch", "helper", "copy", "fread",
    "pread",
];
const MEMORY: &[&str] = &[
    "memcpy",
    "memmove",
    "strcpy",
    "strncpy",
    "strlcpy",
    "strcat",
    "strncat",
    "sprintf",
    "snprintf",
    "vsnprintf",
    "memset",
    "buffer",
    "alloc",
    "alloca",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "dealloc",
    "release",
    "overflow",
    "bounds",
    "bcopy",
    "copyin",
    "copyout",
    "copy_from_user",
    "copy_to_user",
    "rtlcopymemory",
    "exallocatepool",
    "exfreepool",
    "heapalloc",
    "heapfree",
    "kmalloc",
    "kfree",
];
const NUMERIC: &[&str] = &[
    "length", "size", "count", "offset", "negative", "overflow", "range", "maximum", "minimum",
];
const CRYPTO: &[&str] = &[
    "srp",
    "rsa",
    "crypto",
    "encrypt",
    "decrypt",
    "tls",
    "certificate",
    "key exchange",
];
const MAINTENANCE: &[&str] = &[
    "logging",
    "logger",
    "debug",
    "trace",
    "metric",
    "telemetry",
    "cosmetic",
    "rename",
    "copyright",
    "version string",
];

/// Short terms that also occur inside unrelated words: `read` in `pthread`,
/// `uid` in `cpuid`, `rsa` in `traversal`, `file` in `profile`, `free` in
/// `freeze`, `copy` in `copyright`, `auth` in `author`, `state` in `statement`.
/// They count only at the start of a word (and exclude known non-security
/// extensions); common compound spellings such as `getuid` and `chroot` are
/// listed explicitly in the vocabulary instead.
const WORD_START_TERMS: &[&str] = &[
    "read", "uid", "gid", "rsa", "srp", "vnc", "tls", "root", "user", "file", "copy", "step",
    "auth", "free", "state",
];

fn excluded_false_extension(rest: &str, term: &str) -> bool {
    match term {
        "copy" => rest.starts_with("copyright"),
        "auth" => rest.starts_with("author"),
        "read" => rest.starts_with("ready"),
        "free" => rest.starts_with("freez") || rest.starts_with("freed"),
        "state" => rest.starts_with("statement"),
        _ => false,
    }
}

fn is_word_start(raw: &str, index: usize) -> bool {
    if index == 0 {
        return true;
    }
    let bytes = raw.as_bytes();
    let prev = bytes[index - 1];
    if !prev.is_ascii_alphabetic() {
        return true;
    }
    // Preserve CamelCase word boundaries (e.g. `SaveAdvertisedAuthTypes`,
    // `SendRSAResponse`, `CreateFileW`, `ExFreePool`) that lowercasing erases.
    bytes
        .get(index)
        .is_some_and(|&curr| curr.is_ascii_uppercase() && prev.is_ascii_lowercase())
}

fn contains_term_with_raw(lower: &str, raw: &str, term: &str) -> bool {
    if !WORD_START_TERMS.contains(&term) {
        return lower.contains(term);
    }
    let same_len = lower.len() == raw.len();
    lower.match_indices(term).any(|(index, _)| {
        let word_start = if same_len {
            is_word_start(raw, index)
        } else {
            index == 0 || !lower.as_bytes()[index - 1].is_ascii_alphabetic()
        };
        word_start && !excluded_false_extension(&lower[index..], term)
    })
}

fn contains_any_with_raw(lower: &str, raw: &str, terms: &[&str]) -> bool {
    terms
        .iter()
        .any(|term| contains_term_with_raw(lower, raw, term))
}

fn contains_any(text: &str, terms: &[&str]) -> bool {
    let lower: Cow<'_, str> = if text.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(text.to_ascii_lowercase())
    } else {
        Cow::Borrowed(text)
    };
    contains_any_with_raw(&lower, text, terms)
}

fn is_generated_wpp_trace_identifier(value: &str) -> bool {
    let value = value
        .trim_matches(|character: char| !character.is_ascii_alphanumeric() && character != '_');
    let Some(value) = value.strip_prefix("wpp_") else {
        return false;
    };
    let Some(identifier) = value.strip_suffix("_traceguids") else {
        return false;
    };
    identifier.len() == 32 && identifier.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn contains_substantive_maintenance(text: &str) -> bool {
    text.split('\u{1f}')
        .any(|part| !is_generated_wpp_trace_identifier(part) && contains_any(part, MAINTENANCE))
}

// Text/data references are context even when the renderer places them in an
// instruction operand. Only a code symbol used by a call is operation evidence.
fn contextual_operand(instruction: &crate::InstructionInfo, index: usize) -> bool {
    let operand = instruction.operands[index].trim();
    matches!(instruction.operand_types.get(index), Some(17 | 65))
        || (instruction.operand_types.get(index) == Some(&64)
            && !is_call_mnemonic(&instruction.mnemonic.to_ascii_lowercase()))
        || operand.starts_with('"')
        || operand.starts_with("u\"")
}

/// Build systems embed per-build directories in `__FILE__` paths, for example
/// Apple's `BuildRoots/4~CVRVugCd1XlG.../` and `TemporaryDirectory.2P10pp/`.
/// Those components change between otherwise identical builds, while the rest
/// of the path (and its security vocabulary) does not. Only recognized build
/// components are masked: ordinary names such as `AuthV1Policy` stay literal.
const BUILD_ROOT_PARENTS: &[&str] = &["buildroots"];
const TEMPORARY_DIRECTORY_PREFIXES: &[&str] = &["temporarydirectory."];

/// A content digest of at least 16 hex digits, as in Nix store paths or Bazel
/// output bases.
fn is_hex_digest(token: &str) -> bool {
    token.len() >= 16
        && token.bytes().all(|byte| byte.is_ascii_hexdigit())
        && token.bytes().any(|byte| byte.is_ascii_digit())
        && token.bytes().any(|byte| byte.is_ascii_alphabetic())
}

fn mask_path_component(component: &str, parent: Option<&str>) -> String {
    if parent.is_some_and(|parent| BUILD_ROOT_PARENTS.contains(&parent.to_ascii_lowercase().as_str()))
    {
        return "<generated>".into();
    }
    let lower = component.to_ascii_lowercase();
    if let Some(prefix) = TEMPORARY_DIRECTORY_PREFIXES
        .iter()
        .find(|prefix| lower.starts_with(**prefix))
    {
        return format!("{}<generated>", &component[..prefix.len()]);
    }
    component
        .split_inclusive(|character: char| !character.is_ascii_alphanumeric())
        .map(|piece| {
            let token = piece.trim_end_matches(|character: char| !character.is_ascii_alphanumeric());
            if is_hex_digest(token) {
                format!("<generated>{}", &piece[token.len()..])
            } else {
                piece.to_string()
            }
        })
        .collect()
}

/// Comparison key for a context string. Only path-like strings are masked.
fn context_key(text: &str) -> String {
    if !text.contains('/') && !text.contains('\\') {
        return text.to_string();
    }
    let mut key = String::with_capacity(text.len());
    let mut parent = None;
    for (index, component) in text.split(['/', '\\']).enumerate() {
        if index > 0 {
            // Both separators compare equal; Windows and POSIX builds of the
            // same source tree differ only there.
            key.push('/');
        }
        key.push_str(&mask_path_component(component, parent));
        parent = Some(component);
    }
    key
}

/// Context strings keyed by their comparison form. Values keep the original
/// text, which supplies the evidence vocabulary.
fn context_strings(function: &FunctionInfo) -> FxHashMap<String, String> {
    function
        .strings
        .iter()
        .map(String::as_str)
        .chain(function.instructions.iter().flat_map(|ins| {
            ins.operands
                .iter()
                .enumerate()
                .filter_map(move |(i, operand)| {
                    contextual_operand(ins, i).then_some(operand.as_str())
                })
        }))
        .map(|s| {
            let key = context_key(s).to_ascii_lowercase();
            // Keep original casing in the value so CamelCase boundaries survive.
            (key, s.to_string())
        })
        .collect()
}

fn instruction_key(function: &FunctionInfo) -> Vec<String> {
    function
        .instructions
        .iter()
        .map(|instruction| {
            normalized_instruction_content_with_context(instruction, |i| {
                contextual_operand(instruction, i)
            })
        })
        .collect()
}

fn multiset_added<'a>(before: &[String], after: &'a [String]) -> Vec<&'a str> {
    let mut remaining: FxHashMap<&str, usize> = FxHashMap::default();
    for item in before {
        *remaining.entry(item.as_str()).or_default() += 1;
    }
    let mut added = Vec::new();
    for item in after {
        let count = remaining.entry(item.as_str()).or_default();
        if *count > 0 {
            *count -= 1;
        } else {
            added.push(item.as_str());
        }
    }
    added
}

fn join_fact(slot: &mut u8, level: u8) -> bool {
    if level > *slot {
        *slot = level;
        true
    } else {
        false
    }
}

fn observe(facts: &mut SecurityFacts, evidence: &mut BTreeSet<String>, raw_text: &str, level: u8) {
    let text: Cow<'_, str> = if raw_text.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(raw_text.to_ascii_lowercase())
    } else {
        Cow::Borrowed(raw_text)
    };
    let mut hit = |slot: &mut u8, terms: &[&str], label: &str| {
        if contains_any_with_raw(&text, raw_text, terms) {
            join_fact(slot, level);
            evidence.insert(label.to_string());
        }
    };
    hit(
        &mut facts.authentication,
        AUTH,
        "authentication negotiation",
    );
    hit(
        &mut facts.protocol_state,
        STATE,
        "protocol/state transition",
    );
    hit(&mut facts.error_semantics, ERROR, "success/error semantics");
    hit(
        &mut facts.external_input,
        EXTERNAL,
        "remote-input trust boundary",
    );
    hit(
        &mut facts.identity_authority,
        IDENTITY,
        "identity or process authority",
    );
    hit(&mut facts.capability, CAPABILITY, "privileged capability");
    hit(&mut facts.memory, MEMORY, "memory/buffer operation");
    hit(&mut facts.numeric, NUMERIC, "length/range arithmetic");
    hit(
        &mut facts.cryptography,
        CRYPTO,
        "cryptographic/authentication mechanism",
    );
    if contains_substantive_maintenance(&text) {
        join_fact(&mut facts.maintenance, level);
        evidence.insert("maintenance-only vocabulary".to_string());
    }
}

fn is_x86_setcc(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "seta"
            | "setae"
            | "setb"
            | "setbe"
            | "setc"
            | "sete"
            | "setg"
            | "setge"
            | "setl"
            | "setle"
            | "setna"
            | "setnae"
            | "setnb"
            | "setnbe"
            | "setnc"
            | "setne"
            | "setng"
            | "setnge"
            | "setnl"
            | "setnle"
            | "setno"
            | "setnp"
            | "setns"
            | "setnz"
            | "seto"
            | "setp"
            | "setpe"
            | "setpo"
            | "sets"
            | "setz"
    )
}

fn is_arm_cond_branch(mnemonic: &str) -> bool {
    mnemonic.starts_with("b.")
        || matches!(
            mnemonic,
            "beq"
                | "bne"
                | "bcs"
                | "bhs"
                | "bcc"
                | "blo"
                | "bmi"
                | "bpl"
                | "bvs"
                | "bvc"
                | "bhi"
                | "bls"
                | "bge"
                | "blt"
                | "bgt"
                | "ble"
                | "beqz"
                | "bnez"
                | "blez"
                | "bgtz"
                | "bltz"
                | "bgez"
                | "bltu"
                | "bgeu"
        )
}

fn is_guard_instruction(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(
        mnemonic,
        "cmp"
            | "cmpb"
            | "cmpw"
            | "cmpl"
            | "cmpq"
            | "cmn"
            | "ccmp"
            | "ccmn"
            | "fcmp"
            | "fcmpe"
            | "fccmp"
            | "fccmpe"
            | "test"
            | "testb"
            | "testw"
            | "testl"
            | "testq"
            | "tst"
            | "teq"
            | "bt"
            | "bts"
            | "btr"
            | "btc"
            | "ucomiss"
            | "ucomisd"
            | "comiss"
            | "comisd"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "csel"
            | "csinc"
            | "csinv"
            | "csneg"
            | "cset"
            | "csetm"
            | "cinc"
            | "cinv"
            | "cneg"
    ) || mnemonic.starts_with("cmov")
        || is_x86_setcc(mnemonic)
        || is_arm_cond_branch(mnemonic)
        || (mnemonic.starts_with('j')
            && !is_call_mnemonic(mnemonic)
            && !matches!(mnemonic, "j" | "jmp" | "jmpq" | "jmpl" | "jr"))
}

fn is_overflow_branch_instruction(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(mnemonic, "jo" | "jno" | "b.vs" | "b.vc" | "bvs" | "bvc" | "into")
}

fn is_unsigned_bounds_branch(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(
        mnemonic,
        "ja" | "jae"
            | "jb"
            | "jbe"
            | "jna"
            | "jnae"
            | "jnb"
            | "jnbe"
            | "b.hi"
            | "b.hs"
            | "b.lo"
            | "b.ls"
            | "bhi"
            | "bhs"
            | "blo"
            | "bls"
            | "bltu"
            | "bgeu"
    )
}

fn has_memory_call_sink(instructions: &[String]) -> bool {
    instructions.iter().any(|instruction| {
        let mnemonic = instruction.split('\u{1f}').next().unwrap_or_default();
        is_call_mnemonic(mnemonic) && contains_any(instruction, MEMORY)
    })
}

fn observe_instruction(facts: &mut SecurityFacts, evidence: &mut BTreeSet<String>, text: &str) {
    observe(facts, evidence, text, 2);
    if is_guard_instruction(text) {
        join_fact(&mut facts.guard, 2);
        evidence.insert("validation/control-flow instruction".into());
    }
    if is_overflow_branch_instruction(text) {
        join_fact(&mut facts.numeric, 2);
        evidence.insert("integer overflow check instruction".into());
    }
}

fn direct_node(
    before: Option<&FunctionInfo>,
    after: &FunctionInfo,
    match_index: Option<usize>,
) -> Node {
    let before_instructions = before.map(instruction_key).unwrap_or_default();
    let after_instructions = instruction_key(after);
    let added_instructions = multiset_added(&before_instructions, &after_instructions);
    let removed_instructions = multiset_added(&after_instructions, &before_instructions);
    let before_strings = before.map(context_strings).unwrap_or_default();
    let after_strings = context_strings(after);
    let mut added_strings: Vec<_> = after_strings
        .iter()
        .filter(|(key, _)| !before_strings.contains_key(*key))
        .map(|(_, text)| text.clone())
        .collect();
    added_strings.sort();
    let removed_strings: Vec<_> = before_strings
        .iter()
        .filter(|(key, _)| !after_strings.contains_key(*key))
        .map(|(_, text)| text)
        .collect();

    let mut facts = SecurityFacts::default();
    let mut evidence = BTreeSet::new();
    // Lattice join is idempotent; deduplicating delta instructions avoids
    // repeating vocabulary scans on large changed functions.
    let mut seen_delta: FxHashSet<&str> = FxHashSet::default();
    for (direction, instructions) in [
        ("added", &added_instructions),
        ("removed", &removed_instructions),
    ] {
        seen_delta.clear();
        let mut labels = BTreeSet::new();
        for &instruction in instructions {
            if seen_delta.insert(instruction) {
                observe_instruction(&mut facts, &mut labels, instruction);
            }
        }
        evidence.extend(
            labels
                .into_iter()
                .map(|label| format!("{direction}: {label}")),
        );
    }
    let existing_memory_sink =
        has_memory_call_sink(&after_instructions) || has_memory_call_sink(&before_instructions);
    // An added unsigned bounds branch in a function with an existing memory
    // sink is direct bounds-checking evidence even in stripped assembly.
    let added_bounds_branch = added_instructions
        .iter()
        .any(|instruction| is_unsigned_bounds_branch(instruction));
    if added_bounds_branch && existing_memory_sink {
        join_fact(&mut facts.numeric, 2);
        evidence.insert("added unsigned bounds check in a function with a memory operation".into());
    }
    let direct_facts = facts.clone();
    // A bounds check added in front of an unchanged copy is the usual memory-
    // safety fix, but the copy itself is not part of the delta. Record the
    // existing sink as context only: the guard is not proven to dominate it.
    if added_instructions
        .iter()
        .any(|instruction| is_guard_instruction(instruction))
        && existing_memory_sink
    {
        join_fact(&mut facts.memory, 1);
        evidence.insert("added guard in a function with an existing memory operation".into());
    }
    // Strings describe context, not verified operations or trust boundaries.
    if !added_strings.is_empty() {
        let mut labels = BTreeSet::new();
        for string in &added_strings {
            observe(&mut facts, &mut labels, string, 1);
        }
        evidence.extend(
            labels
                .into_iter()
                .map(|label| format!("added string context: {label}")),
        );
    }
    if !removed_strings.is_empty() {
        let mut labels = BTreeSet::new();
        for string in removed_strings {
            observe(&mut facts, &mut labels, string, 1);
        }
        evidence.extend(
            labels
                .into_iter()
                .map(|label| format!("removed string context: {label}")),
        );
    }
    // A meaningful name provides context, but can never be direct evidence.
    // Observe baseline name too when the patched side is stripped/generated.
    observe(&mut facts, &mut evidence, &after.name, 1);
    if let Some(before) = before {
        if before.name != after.name {
            observe(&mut facts, &mut evidence, &before.name, 1);
        }
    }
    let mut counter = BTreeSet::new();
    if facts.maintenance == 2 {
        counter.insert("delta also resembles logging/maintenance work".into());
    }
    if added_instructions.is_empty()
        && removed_instructions.is_empty()
        && added_strings.is_empty()
        && before_strings.keys().all(|key| after_strings.contains_key(key))
    {
        counter.insert("no semantic delta evidence was extracted".into());
    }
    Node {
        address: after.address,
        facts,
        direct_facts,
        evidence,
        counter,
        neighbors: Vec::new(),
        propagated: false,
        match_index,
    }
}

fn direct_mechanic_count(facts: &SecurityFacts) -> usize {
    [
        facts.guard,
        facts.protocol_state,
        facts.error_semantics,
        facts.memory,
        facts.numeric,
        facts.capability,
    ]
    .into_iter()
    .filter(|value| *value == 2)
    .count()
}

fn transfer(source: &SecurityFacts, target: &mut SecurityFacts) -> bool {
    let mut changed = false;
    for (from, to) in [
        (source.authentication, &mut target.authentication),
        (source.protocol_state, &mut target.protocol_state),
        (source.error_semantics, &mut target.error_semantics),
        (source.external_input, &mut target.external_input),
        (source.identity_authority, &mut target.identity_authority),
        (source.capability, &mut target.capability),
        (source.memory, &mut target.memory),
        (source.numeric, &mut target.numeric),
        (source.cryptography, &mut target.cryptography),
    ] {
        if from == 2 {
            changed |= join_fact(to, 1);
        }
    }
    changed
}

fn score(
    facts: &SecurityFacts,
    direct: &SecurityFacts,
    allow_propagated_pattern: bool,
) -> (SecurityRelevanceState, f64) {
    let present = |value: u8| value > 0;
    let auth_state = present(facts.authentication)
        && present(facts.protocol_state)
        && (present(facts.guard) || present(facts.error_semantics));
    let authority_capability = present(facts.identity_authority)
        && present(facts.capability)
        && present(facts.external_input);
    let memory_boundary = present(facts.memory)
        && present(facts.guard)
        && ((present(facts.numeric) && present(facts.external_input))
            || (direct.memory == 2 && direct.guard == 2)
            || (direct.numeric == 2 && direct.guard == 2));
    let direct_auth_state =
        direct.authentication == 2 || direct.protocol_state == 2 || direct.error_semantics == 2;
    let direct_authority =
        direct.identity_authority == 2 || direct.capability == 2 || direct.external_input == 2;
    let direct_memory = direct.memory == 2 || direct.numeric == 2 || direct.external_input == 2;
    let strong_auth_state = auth_state && direct_auth_state;
    let strong_authority = authority_capability && direct_authority;
    let strong_memory = memory_boundary && direct_memory;

    // Linear base score is strictly monotone in all non-maintenance dimensions.
    let dimensions = [
        facts.authentication,
        facts.protocol_state,
        facts.error_semantics,
        facts.external_input,
        facts.identity_authority,
        facts.capability,
        facts.memory,
        facts.numeric,
        facts.guard,
        facts.cryptography,
    ];
    let direct_count = dimensions.iter().filter(|value| **value == 2).count() as f64;
    let context_count = dimensions.iter().filter(|value| **value == 1).count() as f64;
    let linear = (direct_count * 0.13 + context_count * 0.055).min(0.79);

    let value: f64 = if strong_auth_state {
        0.92
    } else if strong_authority {
        0.90
    } else if strong_memory {
        0.87
    } else if allow_propagated_pattern && (auth_state || authority_capability || memory_boundary) {
        linear.max(0.58)
    } else {
        linear
    };
    let positive = value >= 0.30;
    let conflicting = positive && facts.maintenance == 2;
    let state = if conflicting {
        SecurityRelevanceState::Conflicting
    } else if strong_auth_state || strong_authority || strong_memory {
        SecurityRelevanceState::Strong
    } else if positive {
        SecurityRelevanceState::Possible
    } else {
        SecurityRelevanceState::Unknown
    };
    (state, value)
}

fn assessment(node: &Node) -> SecurityAssessment {
    let (state, score_value) = score(&node.facts, &node.direct_facts, node.propagated);
    let (_, direct_score) = score(&node.direct_facts, &node.direct_facts, false);
    let mut evidence: Vec<_> = node.evidence.iter().cloned().collect();
    if node.propagated {
        evidence.push("security context joined from a directly connected changed function".into());
    }
    SecurityAssessment {
        state,
        score: score_value,
        direct_score,
        evidence,
        counter_evidence: node.counter.iter().cloned().collect(),
        propagated: node.propagated,
        facts: node.facts.clone(),
    }
}

pub fn assess_diff(
    functions_a: &[FunctionInfo],
    functions_b: &[FunctionInfo],
    matches: &mut [FunctionMatch],
) -> DiffSecurityAssessments {
    let by_a: FxHashMap<_, _> = functions_a
        .iter()
        .map(|function| (function.address, function))
        .collect();
    let by_b: FxHashMap<_, _> = functions_b
        .iter()
        .map(|function| (function.address, function))
        .collect();
    let matched_a: FxHashSet<_> = matches.iter().map(|item| item.function_a.address).collect();
    let matched_b: FxHashSet<_> = matches.iter().map(|item| item.function_b.address).collect();
    // A renamed callee is the same call; only a changed target is evidence.
    let renames = callee_rename_map(matches, functions_a, functions_b);
    let mut nodes: Vec<Node> = matches
        .par_iter()
        .enumerate()
        .filter_map(|(index, item)| {
            if item.content_match != ContentMatch::Changed {
                return None;
            }
            let (before, after) = (
                by_a.get(&item.function_a.address)?,
                by_b.get(&item.function_b.address)?,
            );
            let before = with_renamed_callees(before, &renames);
            Some(direct_node(Some(&before), after, Some(index)))
        })
        .collect();
    let added_nodes: Vec<Node> = functions_b
        .par_iter()
        .filter(|function| !matched_b.contains(&function.address))
        .map(|function| direct_node(None, function, None))
        .collect();
    nodes.extend(added_nodes);

    let node_by_address: FxHashMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.address, index))
        .collect();
    for (self_idx, node) in nodes.iter_mut().enumerate() {
        if let Some(function) = by_b.get(&node.address) {
            let mut neighbors: Vec<_> = function
                .callees
                .iter()
                .chain(function.callers.iter())
                .filter_map(|address| node_by_address.get(address).copied())
                .filter(|&neighbor| neighbor != self_idx)
                .collect();
            neighbors.sort_unstable();
            neighbors.dedup();
            node.neighbors = neighbors;
        }
    }

    // Level-1 contextual facts never retransmit. One pass over immutable
    // direct facts is the complete evidence-gated one-hop closure.
    let direct: Vec<_> = nodes.iter().map(|node| node.direct_facts.clone()).collect();
    for node in &mut nodes {
        if direct_mechanic_count(&node.direct_facts) < 2 {
            continue;
        }
        for &neighbor in &node.neighbors {
            node.propagated |= transfer(&direct[neighbor], &mut node.facts);
        }
    }

    let mut added = FxHashMap::default();
    for node in &nodes {
        let mut value = assessment(node);
        if let Some(index) = node.match_index {
            if !matches[index].details.binding_anchor && matches[index].ambiguity_margin < 0.01 {
                if value.state == SecurityRelevanceState::Strong {
                    value.state = SecurityRelevanceState::Possible;
                    value.score = value.score.min(0.79);
                    value.direct_score = value.direct_score.min(0.79);
                }
                value.counter_evidence.push(
                    "ambiguous function pairing; verify counterparts before interpreting the delta"
                        .into(),
                );
            }
            matches[index].security = value;
        } else {
            added.insert(node.address, value);
        }
    }

    let removed: FxHashMap<u64, SecurityAssessment> = functions_a
        .par_iter()
        .filter(|function| !matched_a.contains(&function.address))
        .map(|function| {
            let empty = FunctionInfo {
                address: function.address,
                name: function.name.clone(),
                ..Default::default()
            };
            let node = direct_node(Some(function), &empty, None);
            let mut value = assessment(&node);
            if value.state != SecurityRelevanceState::Unknown {
                value.state = SecurityRelevanceState::Conflicting;
                value.counter_evidence.push(
                    "function was removed; the direction of the security effect is uncertain".into(),
                );
            }
            (function.address, value)
        })
        .collect();
    DiffSecurityAssessments { added, removed }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{InstructionInfo, MatchDetails, MatchType};

    #[test]
    fn short_terms_do_not_match_inside_unrelated_words() {
        assert!(!contains_any("bl\u{1f}_pthread_mutex_lock", CAPABILITY));
        assert!(!contains_any("cpuid", IDENTITY));
        assert!(!contains_any("path traversal", CRYPTO));
        assert!(!contains_any("load_profile", CAPABILITY));
        assert!(contains_any("bl\u{1f}_read", CAPABILITY));
        assert!(contains_any("bl\u{1f}_getuid", IDENTITY));
        assert!(contains_any("call\u{1f}chroot", IDENTITY));
        assert!(contains_any("readfile", CAPABILITY));
        assert!(contains_any("rsa_verify", CRYPTO));
        assert!(contains_any("copy_record", CAPABILITY));
    }

    fn function(
        address: u64,
        name: &str,
        instructions: &[(&str, &str)],
        strings: &[&str],
    ) -> FunctionInfo {
        FunctionInfo {
            address,
            name: name.into(),
            instructions: instructions
                .iter()
                .map(|(mnemonic, operands)| InstructionInfo {
                    mnemonic: (*mnemonic).into(),
                    operands: vec![(*operands).into()],
                    ..Default::default()
                })
                .collect(),
            strings: strings.iter().map(|value| (*value).into()).collect(),
            ..Default::default()
        }
    }

    fn changed(before: &FunctionInfo, after: &FunctionInfo) -> FunctionMatch {
        FunctionMatch {
            function_a: before.slimmed_clone(),
            function_b: after.slimmed_clone(),
            content_match: ContentMatch::Changed,
            match_type: MatchType::Heuristic,
            ambiguity_margin: 1.0,
            details: MatchDetails::default(),
            ..Default::default()
        }
    }

    #[test]
    fn operand_context_cannot_masquerade_as_direct_operations() {
        for kind in [17, 65, 64] {
            let mut before = function(1, "worker", &[("mov", "old message")], &[]);
            before.instructions[0].operand_types = vec![kind];
            let mut after = before.clone();
            after.address = 2;
            after.instructions[0].operands[0] = "remote user root file write helper".into();
            let mut matches = vec![changed(&before, &after)];
            assess_diff(&[before], &[after], &mut matches);
            assert_eq!(matches[0].security.direct_score, 0.0, "token {kind}");
            assert_ne!(matches[0].security.state, SecurityRelevanceState::Strong);
        }
        // An executed call to a named capability remains operation evidence.
        let before = function(1, "worker", &[("ret", "")], &[]);
        let mut after = function(2, "worker", &[("bl", "create_file")], &[]);
        after.instructions[0].operand_types = vec![64];
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.facts.capability, 2);
    }

    #[test]
    fn guard_detection_recognizes_x86_conditions_not_arm_bitwise_or_unconditional_branches() {
        for mnemonic in ["jne", "jae", "b.eq", "cbz", "test"] {
            let mut facts = SecurityFacts::default();
            observe_instruction(&mut facts, &mut BTreeSet::new(), mnemonic);
            assert_eq!(facts.guard, 2, "{mnemonic}");
        }
        for mnemonic in ["b", "br", "bl", "blr", "bic", "bfi", "jmp"] {
            let mut facts = SecurityFacts::default();
            observe_instruction(&mut facts, &mut BTreeSet::new(), mnemonic);
            assert_eq!(facts.guard, 0, "{mnemonic}");
        }
    }

    #[test]
    fn removal_only_patch_retains_directional_security_evidence() {
        let before = function(
            1,
            "worker",
            &[
                ("cmp", "auth_state"),
                ("bl", "reject_invalid_auth"),
                ("ret", ""),
            ],
            &[],
        );
        let after = function(2, "worker", &[("ret", "")], &[]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        let security = &matches[0].security;
        assert_eq!(security.state, SecurityRelevanceState::Strong);
        assert!(security.evidence.iter().any(|s| s.starts_with("removed:")));
        assert!(!security.evidence.iter().any(|s| s.starts_with("added:")));
        assert!(!security
            .counter_evidence
            .iter()
            .any(|s| s.contains("no semantic delta")));
    }

    #[test]
    fn whole_removed_function_labels_evidence_as_removed() {
        let before = function(
            1,
            "worker",
            &[("cmp", "auth_state"), ("bl", "reject_invalid_auth")],
            &[],
        );
        let results = assess_diff(&[before], &[], &mut []);
        let security = &results.removed[&1];
        assert_eq!(security.state, SecurityRelevanceState::Conflicting);
        assert!(security.evidence.iter().any(|s| s.starts_with("removed:")));
        assert!(!security.evidence.iter().any(|s| s.starts_with("added:")));
    }

    #[test]
    fn ambiguous_counterparts_do_not_claim_strong_security() {
        let before = function(1, "worker", &[("ret", "")], &[]);
        let after = function(
            2,
            "worker",
            &[("cmp", "auth_state"), ("bl", "reject_invalid_auth")],
            &[],
        );
        let mut pair = changed(&before, &after);
        pair.ambiguity_margin = 0.0;
        let mut matches = vec![pair];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Possible);
        assert!(matches[0]
            .security
            .counter_evidence
            .iter()
            .any(|s| s.contains("ambiguous")));
    }

    #[test]
    fn strings_alone_cannot_claim_strong_or_direct_operation_evidence() {
        let before = function(1, "worker", &[("ret", "")], &[]);
        let after = function(
            2,
            "worker",
            &[("ret", "")],
            &["remote user requested root file write helper; authentication state error"],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        let security = &matches[0].security;
        assert_ne!(security.state, SecurityRelevanceState::Strong);
        assert_eq!(security.direct_score, 0.0);
    }

    #[test]
    fn removed_string_is_context_not_an_operation() {
        let before = function(1, "worker", &[("ret", "")], &["authentication state error"]);
        let after = function(2, "worker", &[("ret", "")], &[]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.direct_score, 0.0);
        assert!(matches[0]
            .security
            .evidence
            .iter()
            .any(|s| s.starts_with("removed string context:")));
        assert!(matches[0].security.counter_evidence.is_empty());
    }

    #[test]
    fn build_root_path_churn_is_not_string_context() {
        let path = |root: &str, temporary: &str| {
            format!(
                "/AppleInternal/Library/BuildRoots/{root}/Library/Caches/com.apple.xbs/\
                 TemporaryDirectory.{temporary}/Sources/RemoteDesktop/ScreensharingDaemon/\
                 DaemonRPCMessageHandler.c"
            )
        };
        let old_path = path("4~CT03ugDqWrVC6SsR-fIDPVcgjo35Rmzwet0V3Yg", "zSpBnw");
        let new_path = path("4~CVRVugCd1XlGwnRtD1jMRjn4aQ0wI89eOxzb5h4", "2P10pp");
        let before = function(1, "worker", &[("ret", "")], &[&old_path]);
        let after = function(2, "worker", &[("ret", "")], &[&new_path]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert!(
            matches[0]
                .security
                .evidence
                .iter()
                .all(|s| !s.contains("string context:")),
            "{:?}",
            matches[0].security.evidence
        );
        assert!(matches[0]
            .security
            .counter_evidence
            .iter()
            .any(|s| s == "no semantic delta evidence was extracted"));

        // A different source file in the same build root is still a change.
        let moved = new_path.replace("DaemonRPCMessageHandler.c", "AuthenticationHandler.c");
        let before = function(1, "worker", &[("ret", "")], &[&old_path]);
        let after = function(2, "worker", &[("ret", "")], &[&moved]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert!(matches[0]
            .security
            .evidence
            .iter()
            .any(|s| s.starts_with("added string context:")));
    }

    #[test]
    fn only_recognized_build_components_are_masked() {
        assert_eq!(
            context_key("BuildRoots/4~CT03ugDqWrVC6SsR-fIDPVcgjo35Rmzwet0V3Yg/x/TemporaryDirectory.zSpBnw/a.c"),
            "BuildRoots/<generated>/x/TemporaryDirectory.<generated>/a.c"
        );
        assert_eq!(
            context_key("/nix/store/0c7f3a9d2b8e41f6a5d9c3e7b1f0a2d4-openssl-3.0/lib"),
            "/nix/store/<generated>-openssl-3.0/lib"
        );
        // Ordinary mixed-case, numbered names keep their security vocabulary.
        assert_eq!(context_key("/etc/AuthV1Policy"), "/etc/AuthV1Policy");
        assert_eq!(context_key("/opt/arm64e/x86_64/UTF8String.m"), "/opt/arm64e/x86_64/UTF8String.m");
        // Without a path separator, nothing is masked.
        assert_eq!(context_key("BuildRoots 4~CT03ugDqWrVC6SsR"), "BuildRoots 4~CT03ugDqWrVC6SsR");
    }

    #[test]
    fn versioned_policy_paths_remain_security_context() {
        let before = function(1, "worker", &[("ret", "")], &["/etc/AuthV1Policy"]);
        let after = function(2, "worker", &[("ret", "")], &["/etc/UserV2Policy"]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        let evidence = &matches[0].security.evidence;
        assert!(evidence.iter().any(|s| s == "added string context: identity or process authority"), "{evidence:?}");
        assert!(evidence.iter().any(|s| s == "removed string context: authentication negotiation"), "{evidence:?}");
    }

    #[test]
    fn authentication_state_guard_is_strong() {
        let before = function(1, "HandleAuthTypeMessage", &[("mov", "x0")], &[]);
        let after = function(
            2,
            "HandleAuthTypeMessage",
            &[("mov", "x0"), ("cmp", "auth_state")],
            &["selected authentication type was not advertised by server"],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(matches[0].security.score >= 0.9);
    }

    #[test]
    fn authority_capability_is_strong() {
        let before = function(1, "copy_file", &[("mov", "x0")], &[]);
        let after = function(
            2,
            "copy_file",
            &[("mov", "x0"), ("bl", "create_file")],
            &["remote user requested root file write helper"],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);
    }

    #[test]
    fn maintenance_only_delta_is_not_promoted() {
        let before = function(1, "worker", &[("mov", "x0")], &[]);
        let after = function(
            2,
            "worker",
            &[("mov", "x0"), ("bl", "logger")],
            &["debug logging metric"],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Unknown);
    }

    #[test]
    fn generated_wpp_trace_guid_churn_does_not_veto_security_evidence() {
        let before = function(
            1,
            "Dot11Translate80211ToEthernetNdisPacket",
            &[
                ("mov", "x0"),
                ("lea", "WPP_d606735c9a8dbdba9f6da3deef1e980d_Traceguids"),
            ],
            &[],
        );
        let after = function(
            2,
            "Dot11Translate80211ToEthernetNdisPacket",
            &[
                ("mov", "x0"),
                ("lea", "WPP_9907afff6807279fc60edbc71b8dfc63_Traceguids"),
                ("cmp", "protocol_state"),
            ],
            &[],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);

        assert_eq!(matches[0].security.state, SecurityRelevanceState::Possible);
        assert!(!matches[0]
            .security
            .evidence
            .iter()
            .any(|value| value.ends_with("maintenance-only vocabulary")));
        assert!(!matches[0]
            .security
            .counter_evidence
            .iter()
            .any(|value| value.contains("maintenance")));
    }

    #[test]
    fn ordinary_trace_delta_still_counts_as_maintenance() {
        let before = function(1, "worker", &[("mov", "x0")], &[]);
        let after = function(
            2,
            "worker",
            &[("mov", "x0"), ("bl", "TraceSecurityState")],
            &[],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);

        assert!(matches[0]
            .security
            .evidence
            .iter()
            .any(|value| value.ends_with("maintenance-only vocabulary")));
    }

    #[test]
    fn security_name_and_guard_without_semantic_delta_is_unknown() {
        let before = function(1, "HandleAuthTypeMessage", &[("mov", "x0")], &[]);
        let after = function(
            2,
            "HandleAuthTypeMessage",
            &[("mov", "x0"), ("cbz", "x0")],
            &[],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Unknown);
    }

    #[test]
    fn fixed_point_lifts_one_hop_guard_but_not_two_hops() {
        let old_seed = function(1, "auth_helper", &[("mov", "x0")], &[]);
        let mut seed = function(
            11,
            "auth_helper",
            &[("mov", "x0"), ("cmp", "auth_state")],
            &["remote authentication state rejected"],
        );
        let old_caller = function(2, "caller", &[("mov", "x0")], &[]);
        let mut caller = function(
            12,
            "caller",
            &[("mov", "x0"), ("cbz", "x0"), ("bl", "create_file")],
            &[],
        );
        let old_outer = function(3, "outer", &[("mov", "x0")], &[]);
        let mut outer = function(13, "outer", &[("mov", "x0"), ("cbz", "x0")], &[]);
        seed.callers = vec![12];
        caller.callees = vec![11];
        caller.callers = vec![13];
        outer.callees = vec![12];
        let mut matches = vec![
            changed(&old_seed, &seed),
            changed(&old_caller, &caller),
            changed(&old_outer, &outer),
        ];
        assess_diff(
            &[old_seed, old_caller, old_outer],
            &[seed, caller, outer],
            &mut matches,
        );
        assert!(matches[1].security.propagated);
        assert_eq!(matches[1].security.state, SecurityRelevanceState::Possible);
        assert!(!matches[2].security.propagated);
        assert_eq!(matches[2].security.state, SecurityRelevanceState::Unknown);
    }

    #[test]
    fn lone_guard_does_not_inherit_security_context() {
        let old_seed = function(1, "auth_helper", &[("mov", "x0")], &[]);
        let mut seed = function(
            11,
            "auth_helper",
            &[("mov", "x0"), ("cmp", "auth_state")],
            &["remote authentication state rejected"],
        );
        let old_caller = function(2, "generated_helper", &[("mov", "x0")], &[]);
        let mut caller = function(12, "generated_helper", &[("mov", "x0"), ("cbz", "x0")], &[]);
        seed.callers = vec![12];
        caller.callees = vec![11];
        let mut matches = vec![changed(&old_seed, &seed), changed(&old_caller, &caller)];

        assess_diff(&[old_seed, old_caller], &[seed, caller], &mut matches);

        assert!(!matches[1].security.propagated);
        assert_eq!(matches[1].security.state, SecurityRelevanceState::Unknown);
    }

    #[test]
    fn unconditional_jumps_and_calls_are_not_guard_instructions() {
        for mnemonic in ["jmp", "jmpq", "jmpl", "j", "jr", "jal", "jalr"] {
            assert!(
                !is_guard_instruction(&format!("{mnemonic}\u{1f}target")),
                "{mnemonic} should not be classified as a guard instruction"
            );
        }
        for mnemonic in ["je", "jne", "jg", "jbe", "cmp", "test", "cbz", "cbnz", "b.eq"] {
            assert!(
                is_guard_instruction(&format!("{mnemonic}\u{1f}target")),
                "{mnemonic} should be classified as a guard instruction"
            );
        }
    }

    #[test]
    fn arm64_and_x86_branchless_and_overflow_guards_are_recognized() {
        for mnemonic in ["cmn", "tst", "ccmp", "csel", "cset", "cmovae", "setne", "jo", "b.vs"] {
            let mut facts = SecurityFacts::default();
            observe_instruction(&mut facts, &mut BTreeSet::new(), mnemonic);
            assert_eq!(facts.guard, 2, "{mnemonic} should set guard=2");
        }
        for mnemonic in ["jo", "jno", "b.vs", "b.vc"] {
            let mut facts = SecurityFacts::default();
            observe_instruction(&mut facts, &mut BTreeSet::new(), mnemonic);
            assert_eq!(facts.numeric, 2, "{mnemonic} should set numeric=2");
        }
    }

    #[test]
    fn bounds_check_on_existing_memcpy_is_strong_without_strings() {
        let mut before = function(1, "sub_1000", &[("bl", "___memcpy_chk"), ("ret", "")], &[]);
        before.instructions[0].operand_types = vec![67];
        let mut after = function(
            2,
            "sub_2000",
            &[
                ("cmp", "x2, #0x40"),
                ("b.ls", "0x2010"),
                ("bl", "___memcpy_chk"),
                ("ret", ""),
            ],
            &[],
        );
        after.instructions[2].operand_types = vec![67];
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        let security = &matches[0].security;
        assert_eq!(security.facts.guard, 2);
        assert_eq!(security.facts.numeric, 2);
        assert_eq!(security.facts.memory, 1);
        assert_eq!(security.state, SecurityRelevanceState::Strong);
        assert!(security.direct_score <= security.score);
    }

    #[test]
    fn security_lattice_score_is_monotone_and_direct_bounded() {
        // High linear score + propagated pattern must not drop down to 0.58.
        let direct = SecurityFacts {
            authentication: 1,
            protocol_state: 1,
            guard: 2,
            cryptography: 2,
            numeric: 2,
            memory: 2,
            capability: 2,
            ..Default::default()
        };
        let (_, plain) = score(&direct, &direct, false);
        let (_, propagated) = score(&direct, &direct, true);
        assert!(
            propagated >= plain,
            "propagated ({propagated}) must not be less than plain ({plain})"
        );
        // Joining additional positive facts must never reduce score.
        let mut richer = direct.clone();
        richer.external_input = 2;
        let (_, richer_score) = score(&richer, &richer, true);
        assert!(richer_score >= propagated);
    }

    #[test]
    fn false_word_extensions_do_not_trigger_security_or_capability() {
        assert!(!contains_any("copyright 2026", CAPABILITY));
        assert!(contains_any("copyright 2026", MAINTENANCE));
        assert!(!contains_any("author_name", AUTH));
        assert!(!contains_any("sql_statement", STATE));
        assert!(!contains_any("is_ready", CAPABILITY));
        assert!(!contains_any("freeze_state", MEMORY));
        assert!(contains_any("free_buffer", MEMORY));
        // CamelCase boundaries must still match security vocabulary.
        assert!(contains_any("SaveAdvertisedAuthTypes", AUTH));
        assert!(contains_any("SendRSAResponse", CRYPTO));
        assert!(contains_any("HandleViewerAuthenticationMessages", AUTH));
        assert!(contains_any("CreateFileW", CAPABILITY));
        assert!(contains_any("ExFreePool", MEMORY));
        assert!(!contains_any("AuthorName", AUTH));
    }

    #[test]
    fn baseline_name_supplies_context_when_target_is_stripped() {
        let before = function(1, "HandleAuthTypeMessage", &[("mov", "x0")], &[]);
        let after = function(2, "sub_2000", &[("mov", "x0"), ("cmp", "auth_state")], &[]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.facts.external_input, 1);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);
    }

    #[test]
    fn recursive_function_does_not_self_propagate() {
        let before = function(1, "rec", &[("ret", "")], &[]);
        let mut after = function(2, "rec", &[("cmp", "x0"), ("bl", "create_file")], &[]);
        after.instructions[1].operand_types = vec![64];
        after.callees = vec![2];
        after.callers = vec![2];
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert!(!matches[0].security.propagated);
    }
}

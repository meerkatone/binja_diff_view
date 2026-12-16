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
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};

pub struct DiffSecurityAssessments {
    pub added: FxHashMap<u64, SecurityAssessment>,
    pub removed: FxHashMap<u64, SecurityAssessment>,
}

#[derive(Clone)]
struct Node {
    address: u64,
    facts: SecurityFacts,
    direct_facts: SecurityFacts,
    delta_string_facts: SecurityFacts,
    propagated_facts: SecurityFacts,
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
    "length",
    "size",
    "count",
    "offset",
    "negative",
    "overflow",
    "underflow",
    "signed",
    "unsigned",
    "range",
    "maximum",
    "minimum",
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
    "copyright",
    "version string",
];

/// Short terms that also occur inside unrelated words: `read` in `pthread`,
/// `uid` in `cpuid`, `rsa` in `traversal`, `file` in `profile`, `free` in
/// `freeze`, `copy` in `copyright`, `auth` in `author`, `state` in `statement`,
/// `trace` in `ptrace`/`ktrace`. They count only at the start of a word (and
/// exclude known non-security extensions); common compound spellings such as
/// `getuid` and `chroot` are listed explicitly in the vocabulary instead.
const WORD_START_TERMS: &[&str] = &[
    "read", "uid", "gid", "rsa", "srp", "vnc", "tls", "root", "user", "file", "copy", "step",
    "auth", "free", "state", "trace", "signed",
];

fn excluded_false_extension(rest: &str, term: &str) -> bool {
    match term {
        "copy" => rest.starts_with("copyright"),
        "auth" => rest.starts_with("author"),
        "read" => rest.starts_with("ready"),
        "free" => rest.starts_with("freez"),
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
    // Preserve CamelCase word boundaries, including after acronyms:
    // `SaveAdvertisedAuthTypes`, `SendRSAResponse`, `HTTPAuth`, `SSLFree`, `CreateFileW`.
    bytes.get(index).is_some_and(|&curr| {
        curr.is_ascii_uppercase()
            && (prev.is_ascii_lowercase()
                || bytes
                    .get(index + 1)
                    .is_some_and(|next| next.is_ascii_lowercase()))
    })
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
    let lower: Cow<'_, str> = if value.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    };
    let trimmed = lower
        .trim_matches(|character: char| !character.is_ascii_alphanumeric() && character != '_');
    let Some(rest) = trimmed.strip_prefix("wpp_") else {
        return false;
    };
    let Some(identifier) = rest.strip_suffix("_traceguids") else {
        return false;
    };
    identifier.len() == 32 && identifier.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn contains_substantive_maintenance(raw_text: &str) -> bool {
    raw_text
        .split('\u{1f}')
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
    if contains_substantive_maintenance(raw_text) {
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

fn is_signed_bounds_branch(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(
        mnemonic,
        "jg" | "jge"
            | "jl"
            | "jle"
            | "jng"
            | "jnge"
            | "jnl"
            | "jnle"
            | "js"
            | "jns"
            | "b.gt"
            | "b.ge"
            | "b.lt"
            | "b.le"
            | "b.mi"
            | "b.pl"
            | "bgt"
            | "bge"
            | "blt"
            | "ble"
            | "bmi"
            | "bpl"
            | "bltz"
            | "bgez"
            | "blez"
            | "bgtz"
    )
}

fn is_bounds_or_sign_branch(text: &str) -> bool {
    is_unsigned_bounds_branch(text) || is_signed_bounds_branch(text)
}

fn is_sign_extend_instruction(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(
        mnemonic,
        "movsx"
            | "movsxd"
            | "movsbq"
            | "movswq"
            | "movslq"
            | "movsbl"
            | "movswl"
            | "movsbw"
            | "cdq"
            | "cdqe"
            | "cqo"
            | "cbw"
            | "cwde"
            | "sxtw"
            | "sxth"
            | "sxtb"
            | "sbfx"
            | "sbfiz"
            | "ldrsw"
            | "ldrsh"
            | "ldrsb"
            | "ldursw"
            | "ldursh"
            | "ldursb"
    )
}

fn is_zero_extend_instruction(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(
        mnemonic,
        "movzx"
            | "movzbq"
            | "movzwq"
            | "movzbl"
            | "movzwl"
            | "movzbw"
            | "uxtw"
            | "uxth"
            | "uxtb"
            | "ubfx"
            | "ubfiz"
    )
}

fn is_signed_div_instruction(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(mnemonic, "idiv" | "idivb" | "idivw" | "idivl" | "idivq" | "sdiv")
}

fn is_unsigned_div_instruction(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(mnemonic, "div" | "divb" | "divw" | "divl" | "divq" | "udiv")
}

fn is_arithmetic_shift_instruction(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(
        mnemonic,
        "sar" | "sarb" | "sarw" | "sarl" | "sarq" | "asr" | "asrv" | "sra" | "srai" | "sraw"
            | "srawi"
    )
}

fn is_logical_shift_instruction(text: &str) -> bool {
    let mnemonic = text.split('\u{1f}').next().unwrap_or_default();
    matches!(
        mnemonic,
        "shr" | "shrb" | "shrw" | "shrl" | "shrq" | "lsr" | "lsrv" | "srl" | "srli" | "srlw"
            | "srlwi"
    )
}

fn has_opposite_pair(
    removed: &[&str],
    added: &[&str],
    left: fn(&str) -> bool,
    right: fn(&str) -> bool,
) -> bool {
    (removed.iter().any(|i| left(i)) && added.iter().any(|i| right(i)))
        || (removed.iter().any(|i| right(i)) && added.iter().any(|i| left(i)))
}

fn has_memory_call_sink(instructions: &[String]) -> bool {
    instructions.iter().any(|instruction| {
        let mnemonic = instruction.split('\u{1f}').next().unwrap_or_default();
        is_call_mnemonic(mnemonic) && contains_any(instruction, MEMORY)
    })
}

fn is_stack_or_global_base_token(token: &str) -> bool {
    matches!(
        token.trim().to_ascii_lowercase().as_str(),
        "rsp" | "rbp" | "esp" | "ebp" | "rip" | "eip" | "x29" | "fp" | "sp" | "s0"
    )
}

fn is_x86_mem_qualifier(token: &str) -> bool {
    matches!(
        token.trim().to_ascii_lowercase().as_str(),
        "byte"
            | "word"
            | "dword"
            | "qword"
            | "oword"
            | "tword"
            | "xmmword"
            | "ymmword"
            | "zmmword"
            | "ptr"
            | "near"
            | "far"
    )
}

fn memory_bracket_is_non_stack(operands: &[String], open_idx: usize) -> bool {
    let first = &operands[open_idx];
    if first.contains('[') && first.contains(']') {
        let lower = first.to_ascii_lowercase();
        if let (Some(l), Some(r)) = (lower.find('['), lower.rfind(']')) {
            let inside = &lower[l + 1..r];
            return !inside
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(is_stack_or_global_base_token);
        }
    }
    let mut found_close = false;
    let mut has_stack_or_global = false;
    for tok in &operands[open_idx + 1..] {
        if tok == "]" || tok.ends_with(']') {
            found_close = true;
            break;
        }
        if is_stack_or_global_base_token(tok) {
            has_stack_or_global = true;
        }
    }
    found_close && !has_stack_or_global
}

fn is_non_stack_memory_store(instruction: &crate::InstructionInfo) -> bool {
    let mnemonic = instruction.mnemonic.trim().to_ascii_lowercase();
    let base = mnemonic.strip_prefix("rep ").unwrap_or(&mnemonic);
    let base = base.strip_prefix("repe ").unwrap_or(base);
    let base = base.strip_prefix("repne ").unwrap_or(base);
    if matches!(
        base,
        "movsb" | "movsw" | "movsq" | "stosb" | "stosw" | "stosd" | "stosq"
    ) || (base == "movsd" && instruction.operands.is_empty())
    {
        return true;
    }
    let first_bracket = instruction
        .operands
        .iter()
        .position(|op| op.contains('['));
    // x86/x64 stores: destination memory operand comes first (optionally preceded
    // by size qualifiers like `byte`/`dword`/`qword`/`ptr`).
    if base.starts_with("mov") || base.starts_with("vmov") || base.starts_with("xchg") {
        if let Some(open_idx) = first_bracket {
            let dest_is_memory = instruction.operands[..open_idx]
                .iter()
                .all(|tok| is_x86_mem_qualifier(tok));
            if dest_is_memory && memory_bracket_is_non_stack(&instruction.operands, open_idx) {
                return true;
            }
        }
        return false;
    }
    // ARM/ARM64/RISC-V stores: memory operand is any non-stack `[...]` operand.
    if matches!(
        base,
        "str"
            | "strb"
            | "strh"
            | "stp"
            | "stur"
            | "sturb"
            | "sturh"
            | "stlr"
            | "stlrb"
            | "stlrh"
            | "st1"
            | "st2"
            | "st3"
            | "st4"
            | "sb"
            | "sh"
            | "sw"
            | "sd"
    ) {
        if let Some(open_idx) = first_bracket {
            return memory_bracket_is_non_stack(&instruction.operands, open_idx);
        }
    }
    false
}

const MAX_CFG_ANALYSIS_BLOCKS: usize = 2000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum GuardSinkRelation {
    #[default]
    None,
    Gates,
    Dominates,
}

impl GuardSinkRelation {
    fn join(self, other: Self) -> Self {
        self.max(other)
    }
}

struct FunctionCfg {
    entry: usize,
    succs: Vec<Vec<usize>>,
    preds: Vec<Vec<usize>>,
    rpo_num: Vec<usize>,
    idom: Vec<usize>,
    in_loop: Vec<bool>,
    block_keys: Vec<Vec<String>>,
    block_hashes: Vec<u64>,
    has_memory_sink: Vec<bool>,
    has_guard: Vec<bool>,
    has_bounds_branch: Vec<bool>,
    is_exit_or_error: Vec<bool>,
    blocks_complete: bool,
}

fn hash_block_keys(keys: &[String]) -> u64 {
    let mut hasher = FxHasher::default();
    keys.len().hash(&mut hasher);
    for key in keys {
        key.hash(&mut hasher);
    }
    hasher.finish()
}

fn block_multiset_dice(a: &[String], b: &[String]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut counts: FxHashMap<&str, usize> = FxHashMap::default();
    for item in a {
        *counts.entry(item.as_str()).or_default() += 1;
    }
    let mut overlap = 0usize;
    for item in b {
        if let Some(count) = counts.get_mut(item.as_str()) {
            if *count > 0 {
                *count -= 1;
                overlap += 1;
            }
        }
    }
    (2.0 * overlap as f64) / ((a.len() + b.len()) as f64)
}

fn compute_in_loop(n: usize, succs: &[Vec<usize>]) -> Vec<bool> {
    let mut in_loop = vec![false; n];
    for (i, edges) in succs.iter().enumerate() {
        if edges.contains(&i) {
            in_loop[i] = true;
        }
    }
    // Iterative Tarjan SCC to mark all blocks in cycles of length >= 2.
    let mut index_counter = 0usize;
    let mut indices = vec![usize::MAX; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    for start in 0..n {
        if indices[start] != usize::MAX {
            continue;
        }
        indices[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));
        while let Some((v, edge_pos)) = call_stack.last_mut() {
            let v = *v;
            if *edge_pos < succs[v].len() {
                let w = succs[v][*edge_pos];
                *edge_pos += 1;
                if indices[w] == usize::MAX {
                    indices[w] = index_counter;
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v] = lowlink[v].min(indices[w]);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v]);
                }
                if lowlink[v] == indices[v] {
                    let mut component = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        component.push(w);
                        if w == v {
                            break;
                        }
                    }
                    if component.len() > 1 {
                        for node in component {
                            in_loop[node] = true;
                        }
                    }
                }
            }
        }
    }
    in_loop
}

fn compute_rpo_and_idom(
    n: usize,
    entry: usize,
    succs: &[Vec<usize>],
    preds: &[Vec<usize>],
) -> (Vec<usize>, Vec<usize>) {
    // Iterative post-order DFS from entry to compute Reverse Post-Order.
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    let mut stack = vec![(entry, 0usize)];
    visited[entry] = true;
    while let Some((v, edge_pos)) = stack.last_mut() {
        let v = *v;
        if *edge_pos < succs[v].len() {
            let w = succs[v][*edge_pos];
            *edge_pos += 1;
            if !visited[w] {
                visited[w] = true;
                stack.push((w, 0));
            }
        } else {
            stack.pop();
            postorder.push(v);
        }
    }
    postorder.reverse();
    let rpo = postorder;
    let mut rpo_num = vec![usize::MAX; n];
    for (idx, &node) in rpo.iter().enumerate() {
        rpo_num[node] = idx;
    }

    // Cooper-Harvey-Kennedy iterative dominator tree.
    let mut idom = vec![usize::MAX; n];
    idom[entry] = entry;
    let intersect = |mut a: usize, mut b: usize, idom: &[usize], rpo_num: &[usize]| -> usize {
        while a != b {
            while rpo_num[a] > rpo_num[b] {
                a = idom[a];
            }
            while rpo_num[b] > rpo_num[a] {
                b = idom[b];
            }
        }
        a
    };
    let mut changed = true;
    while changed {
        changed = false;
        for &b in rpo.iter().skip(1) {
            let mut new_idom = usize::MAX;
            for &p in &preds[b] {
                if idom[p] == usize::MAX {
                    continue;
                }
                new_idom = if new_idom == usize::MAX {
                    p
                } else {
                    intersect(p, new_idom, &idom, &rpo_num)
                };
            }
            if new_idom != usize::MAX && idom[b] != new_idom {
                idom[b] = new_idom;
                changed = true;
            }
        }
    }
    (rpo_num, idom)
}

impl FunctionCfg {
    fn build(function: &FunctionInfo) -> Option<Self> {
        let n = function.basic_blocks.len();
        if n == 0 {
            return None;
        }
        let addr_to_idx: FxHashMap<u64, usize> = function
            .basic_blocks
            .iter()
            .enumerate()
            .map(|(i, bb)| (bb.address, i))
            .collect();
        let entry = addr_to_idx.get(&function.address).copied().unwrap_or(0);
        let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, bb) in function.basic_blocks.iter().enumerate() {
            for &target in &bb.edges {
                if let Some(&j) = addr_to_idx.get(&target) {
                    if !succs[i].contains(&j) {
                        succs[i].push(j);
                        preds[j].push(i);
                    }
                }
            }
        }
        let total_block_insns: usize = function
            .basic_blocks
            .iter()
            .map(|bb| bb.instructions.len())
            .sum();
        let blocks_complete =
            function.instructions.is_empty() || total_block_insns == function.instructions.len();
        let in_loop = compute_in_loop(n, &succs);
        let (rpo_num, idom) = if n <= MAX_CFG_ANALYSIS_BLOCKS {
            compute_rpo_and_idom(n, entry, &succs, &preds)
        } else {
            (vec![usize::MAX; n], vec![usize::MAX; n])
        };

        let mut block_keys = Vec::with_capacity(n);
        let mut block_hashes = Vec::with_capacity(n);
        let mut has_memory_sink = vec![false; n];
        let mut has_guard = vec![false; n];
        let mut has_bounds_branch = vec![false; n];
        let mut is_exit_or_error = vec![false; n];

        for (i, bb) in function.basic_blocks.iter().enumerate() {
            let keys: Vec<String> = bb
                .instructions
                .iter()
                .map(|ins| {
                    normalized_instruction_content_with_context(ins, |op_idx| {
                        contextual_operand(ins, op_idx)
                    })
                })
                .collect();
            let has_call_sink = has_memory_call_sink(&keys);
            let has_loop_store = in_loop[i] && bb.instructions.iter().any(is_non_stack_memory_store);
            has_memory_sink[i] = has_call_sink || has_loop_store;
            has_guard[i] = keys.iter().any(|k| is_guard_instruction(k));
            has_bounds_branch[i] = keys.iter().any(|k| is_bounds_or_sign_branch(k));
            let has_error_call = keys.iter().any(|k| {
                let mnemonic = k.split('\u{1f}').next().unwrap_or_default();
                is_call_mnemonic(mnemonic) && contains_any(k, ERROR)
            });
            is_exit_or_error[i] = succs[i].is_empty() || has_error_call;
            block_hashes.push(hash_block_keys(&keys));
            block_keys.push(keys);
        }

        Some(Self {
            entry,
            succs,
            preds,
            rpo_num,
            idom,
            in_loop,
            block_keys,
            block_hashes,
            has_memory_sink,
            has_guard,
            has_bounds_branch,
            is_exit_or_error,
            blocks_complete,
        })
    }

    fn has_any_memory_sink(&self) -> bool {
        self.has_memory_sink.iter().any(|&v| v)
    }

    fn has_inline_loop_sink(&self) -> bool {
        self.in_loop
            .iter()
            .zip(&self.has_memory_sink)
            .any(|(&l, &s)| l && s)
    }

    fn dominates(&self, a: usize, b: usize) -> bool {
        if self.rpo_num[a] == usize::MAX || self.rpo_num[b] == usize::MAX {
            return false;
        }
        let mut curr = b;
        while curr != a {
            if curr == self.entry || self.idom[curr] == curr || self.idom[curr] == usize::MAX {
                return false;
            }
            curr = self.idom[curr];
        }
        true
    }

    fn can_reach_any(&self, start: usize, targets: &[bool]) -> bool {
        if targets[start] {
            return true;
        }
        let mut visited = vec![false; self.succs.len()];
        let mut stack = vec![start];
        visited[start] = true;
        while let Some(v) = stack.pop() {
            for &w in &self.succs[v] {
                if targets[w] {
                    return true;
                }
                if !visited[w] {
                    visited[w] = true;
                    stack.push(w);
                }
            }
        }
        false
    }

    fn gates_any_sink(&self, guard_block: usize, sinks: &[bool]) -> GuardSinkRelation {
        if self.succs.len() > MAX_CFG_ANALYSIS_BLOCKS {
            return if sinks.iter().any(|&s| s) {
                GuardSinkRelation::Gates
            } else {
                GuardSinkRelation::None
            };
        }
        for (s, &is_sink) in sinks.iter().enumerate() {
            if is_sink && s != guard_block && self.dominates(guard_block, s) {
                return GuardSinkRelation::Dominates;
            }
        }
        if self.can_reach_any(guard_block, sinks) {
            return GuardSinkRelation::Gates;
        }
        GuardSinkRelation::None
    }

    fn has_non_sink_successor(&self, block: usize, sinks: &[bool]) -> bool {
        self.succs[block]
            .iter()
            .any(|&succ| !self.can_reach_any(succ, sinks))
    }
}

fn match_cfg_blocks(cfg_a: &FunctionCfg, cfg_b: &FunctionCfg) -> (Vec<Option<usize>>, Vec<Option<usize>>) {
    let na = cfg_a.block_keys.len();
    let nb = cfg_b.block_keys.len();
    let mut a_to_b = vec![None; na];
    let mut b_to_a = vec![None; nb];

    let pair = |a: usize, b: usize, a_to_b: &mut [Option<usize>], b_to_a: &mut [Option<usize>]| {
        if a_to_b[a].is_none() && b_to_a[b].is_none() {
            a_to_b[a] = Some(b);
            b_to_a[b] = Some(a);
            true
        } else {
            false
        }
    };

    // Phase 1a: Seed entry blocks when they are identical or reasonably similar.
    let ea = cfg_a.entry;
    let eb = cfg_b.entry;
    if cfg_a.block_hashes[ea] == cfg_b.block_hashes[eb]
        || block_multiset_dice(&cfg_a.block_keys[ea], &cfg_b.block_keys[eb]) >= 0.4
    {
        pair(ea, eb, &mut a_to_b, &mut b_to_a);
    }

    // Phase 1b: Seed unique exact-hash blocks.
    let mut unique_a: FxHashMap<u64, Option<usize>> = FxHashMap::default();
    for (a, &h) in cfg_a.block_hashes.iter().enumerate() {
        if a_to_b[a].is_some() {
            continue;
        }
        unique_a
            .entry(h)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(a));
    }
    let mut unique_b: FxHashMap<u64, Option<usize>> = FxHashMap::default();
    for (b, &h) in cfg_b.block_hashes.iter().enumerate() {
        if b_to_a[b].is_some() {
            continue;
        }
        unique_b
            .entry(h)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(b));
    }
    for (h, opt_a) in unique_a {
        if let (Some(a), Some(Some(b))) = (opt_a, unique_b.get(&h)) {
            pair(a, *b, &mut a_to_b, &mut b_to_a);
        }
    }

    // Phase 2: Iterative CFG neighbor propagation (successors and predecessors).
    for _ in 0..4 {
        let mut progress = false;
        let matched: Vec<(usize, usize)> = a_to_b
            .iter()
            .enumerate()
            .filter_map(|(a, b)| b.map(|b| (a, b)))
            .collect();
        for (a, b) in matched {
            for (neighbors_a, neighbors_b) in [
                (&cfg_a.succs[a], &cfg_b.succs[b]),
                (&cfg_a.preds[a], &cfg_b.preds[b]),
            ] {
                let ua: Vec<usize> = neighbors_a
                    .iter()
                    .copied()
                    .filter(|&x| a_to_b[x].is_none())
                    .collect();
                let ub: Vec<usize> = neighbors_b
                    .iter()
                    .copied()
                    .filter(|&y| b_to_a[y].is_none())
                    .collect();
                if ua.is_empty() || ub.is_empty() {
                    continue;
                }
                if ua.len() == 1 && ub.len() == 1 {
                    let sa = ua[0];
                    let sb = ub[0];
                    if cfg_a.block_hashes[sa] == cfg_b.block_hashes[sb]
                        || block_multiset_dice(&cfg_a.block_keys[sa], &cfg_b.block_keys[sb]) >= 0.25
                    {
                        progress |= pair(sa, sb, &mut a_to_b, &mut b_to_a);
                    }
                    continue;
                }
                for &sa in &ua {
                    if a_to_b[sa].is_some() {
                        continue;
                    }
                    let mut best: Option<(usize, f64)> = None;
                    let mut second = 0.0f64;
                    for &sb in &ub {
                        if b_to_a[sb].is_some() {
                            continue;
                        }
                        let sim = if cfg_a.block_hashes[sa] == cfg_b.block_hashes[sb] {
                            1.0
                        } else {
                            block_multiset_dice(&cfg_a.block_keys[sa], &cfg_b.block_keys[sb])
                        };
                        match best {
                            None => best = Some((sb, sim)),
                            Some((_, best_sim)) if sim > best_sim => {
                                second = best_sim;
                                best = Some((sb, sim));
                            }
                            Some(_) => {
                                second = second.max(sim);
                            }
                        }
                    }
                    if let Some((sb, best_sim)) = best {
                        if best_sim >= 0.5 && (best_sim - second >= 0.1 || best_sim == 1.0 && second < 1.0) {
                            progress |= pair(sa, sb, &mut a_to_b, &mut b_to_a);
                        }
                    }
                }
            }
        }
        if !progress {
            break;
        }
    }

    (a_to_b, b_to_a)
}

#[derive(Default)]
struct CfgDelta {
    has_after_cfg_sinks: bool,
    has_before_cfg_sinks: bool,
    added_bounds_relation: GuardSinkRelation,
    removed_bounds_relation: GuardSinkRelation,
    added_guard_relation: GuardSinkRelation,
    removed_guard_relation: GuardSinkRelation,
    reordered_guard_dominates_sink: bool,
    removed_dominating_guard: bool,
    retargeted_branch_guards_sink: bool,
}

fn analyze_cfg_delta(cfg_a: Option<&FunctionCfg>, cfg_b: Option<&FunctionCfg>) -> CfgDelta {
    let mut delta = CfgDelta::default();
    let Some(cfg_b) = cfg_b else {
        return delta;
    };
    delta.has_after_cfg_sinks = cfg_b.blocks_complete && cfg_b.has_any_memory_sink();
    let Some(cfg_a) = cfg_a else {
        // Added (B-only) function: every block in B is new.
        if delta.has_after_cfg_sinks {
            for b in 0..cfg_b.block_keys.len() {
                if cfg_b.has_bounds_branch[b] {
                    delta.added_bounds_relation = delta
                        .added_bounds_relation
                        .join(cfg_b.gates_any_sink(b, &cfg_b.has_memory_sink));
                }
                if cfg_b.has_guard[b] {
                    delta.added_guard_relation = delta
                        .added_guard_relation
                        .join(cfg_b.gates_any_sink(b, &cfg_b.has_memory_sink));
                }
            }
        }
        return delta;
    };

    delta.has_before_cfg_sinks = cfg_a.blocks_complete && cfg_a.has_any_memory_sink();
    if !cfg_a.blocks_complete
        || !cfg_b.blocks_complete
        || cfg_a.block_keys.len() > MAX_CFG_ANALYSIS_BLOCKS
        || cfg_b.block_keys.len() > MAX_CFG_ANALYSIS_BLOCKS
    {
        // Large CFG fallback: preserve function-wide semantics.
        if delta.has_after_cfg_sinks {
            delta.added_bounds_relation = GuardSinkRelation::Gates;
            delta.added_guard_relation = GuardSinkRelation::Gates;
        }
        if delta.has_before_cfg_sinks {
            delta.removed_bounds_relation = GuardSinkRelation::Gates;
            delta.removed_guard_relation = GuardSinkRelation::Gates;
        }
        return delta;
    }

    let (a_to_b, b_to_a) = match_cfg_blocks(cfg_a, cfg_b);

    // 1. Per-block guard/bounds additions & removals checked against sink domination/reachability.
    if delta.has_after_cfg_sinks {
        for (b, matched_a) in b_to_a.iter().enumerate() {
            let added = match *matched_a {
                None => cfg_b.block_keys[b]
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                Some(a) => multiset_added(&cfg_a.block_keys[a], &cfg_b.block_keys[b]),
            };
            if added.is_empty() {
                continue;
            }
            if added.iter().any(|ins| is_bounds_or_sign_branch(ins)) {
                delta.added_bounds_relation = delta
                    .added_bounds_relation
                    .join(cfg_b.gates_any_sink(b, &cfg_b.has_memory_sink));
            }
            if added.iter().any(|ins| is_guard_instruction(ins)) {
                delta.added_guard_relation = delta
                    .added_guard_relation
                    .join(cfg_b.gates_any_sink(b, &cfg_b.has_memory_sink));
            }
        }
    }
    if delta.has_before_cfg_sinks {
        for (a, matched_b) in a_to_b.iter().enumerate() {
            let removed = match *matched_b {
                None => cfg_a.block_keys[a]
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                Some(b) => multiset_added(&cfg_b.block_keys[b], &cfg_a.block_keys[a]),
            };
            if removed.is_empty() {
                continue;
            }
            if removed.iter().any(|ins| is_bounds_or_sign_branch(ins)) {
                delta.removed_bounds_relation = delta
                    .removed_bounds_relation
                    .join(cfg_a.gates_any_sink(a, &cfg_a.has_memory_sink));
            }
            if removed.iter().any(|ins| is_guard_instruction(ins)) {
                delta.removed_guard_relation = delta
                    .removed_guard_relation
                    .join(cfg_a.gates_any_sink(a, &cfg_a.has_memory_sink));
            }
        }
    }

    // 2. Dominance flips: matched guard moved to dominate (or stop dominating) a matched sink.
    let matched_sinks: Vec<(usize, usize)> = a_to_b
        .iter()
        .enumerate()
        .filter_map(|(sa, opt_sb)| {
            let sb = (*opt_sb)?;
            (cfg_a.has_memory_sink[sa] || cfg_b.has_memory_sink[sb]).then_some((sa, sb))
        })
        .collect();
    if !matched_sinks.is_empty() {
        for (ga, opt_gb) in a_to_b.iter().enumerate() {
            let Some(gb) = *opt_gb else {
                continue;
            };
            if !cfg_a.has_guard[ga] || !cfg_b.has_guard[gb] {
                continue;
            }
            for &(sa, sb) in &matched_sinks {
                if ga == sa || gb == sb {
                    continue;
                }
                let dom_before = cfg_a.dominates(ga, sa);
                let dom_after = cfg_b.dominates(gb, sb);
                if dom_after
                    && !dom_before
                    && cfg_b.succs[gb].len() >= 2
                    && (cfg_b.has_bounds_branch[gb]
                        || cfg_b.has_non_sink_successor(gb, &cfg_b.has_memory_sink))
                {
                    delta.reordered_guard_dominates_sink = true;
                } else if dom_before
                    && !dom_after
                    && cfg_a.succs[ga].len() >= 2
                    && (cfg_a.has_bounds_branch[ga]
                        || cfg_a.has_non_sink_successor(ga, &cfg_a.has_memory_sink))
                {
                    delta.removed_dominating_guard = true;
                }
            }
        }
    }

    // 3. Retargeted conditional branches: matched branch block whose outgoing target changed
    //    to an exit/error path around a sink, or away from a matched memory sink.
    for (a, opt_b) in a_to_b.iter().enumerate() {
        let Some(b) = *opt_b else {
            continue;
        };
        if !cfg_a.has_guard[a]
            || !cfg_b.has_guard[b]
            || cfg_a.succs[a].len() < 2
            || cfg_b.succs[b].len() < 2
        {
            continue;
        }
        let had_exit_or_error_succ = cfg_a.succs[a].iter().any(|&sa| cfg_a.is_exit_or_error[sa]);
        let redirect_to_error_gating_sink = !had_exit_or_error_succ
            && cfg_b.succs[b].iter().any(|&sb| {
                let is_new_target = match b_to_a[sb] {
                    Some(sa) => !cfg_a.succs[a].contains(&sa),
                    None => !cfg_a
                        .succs[a]
                        .iter()
                        .any(|&sa| cfg_a.block_hashes[sa] == cfg_b.block_hashes[sb]),
                };
                is_new_target && cfg_b.is_exit_or_error[sb]
            })
            && cfg_b.gates_any_sink(b, &cfg_b.has_memory_sink) != GuardSinkRelation::None;
        let redirect_away_from_sink = cfg_a.succs[a].iter().any(|&sa| {
            cfg_a.has_memory_sink[sa]
                && a_to_b[sa].is_some_and(|sb| !cfg_b.succs[b].contains(&sb))
        });
        if redirect_to_error_gating_sink || redirect_away_from_sink {
            delta.retargeted_branch_guards_sink = true;
        }
    }

    delta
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
    let cfg_a = before.and_then(FunctionCfg::build);
    let cfg_b = FunctionCfg::build(after);
    let cfg_delta = analyze_cfg_delta(cfg_a.as_ref(), cfg_b.as_ref());
    let existing_memory_sink = has_memory_call_sink(&after_instructions)
        || has_memory_call_sink(&before_instructions)
        || cfg_b.as_ref().is_some_and(FunctionCfg::has_inline_loop_sink)
        || cfg_a.as_ref().is_some_and(FunctionCfg::has_inline_loop_sink);
    // An added or removed bounds/sign branch in a function with an existing
    // memory sink is direct bounds-checking evidence even in stripped assembly.
    // When CFG basic blocks are available, require that the changed branch
    // actually dominates or can reach a memory sink (filtering out unrelated
    // checks strictly after all sinks or on disjoint paths).
    let added_bounds_branch = added_instructions
        .iter()
        .any(|instruction| is_bounds_or_sign_branch(instruction));
    let removed_bounds_branch = removed_instructions
        .iter()
        .any(|instruction| is_bounds_or_sign_branch(instruction));
    if added_bounds_branch && existing_memory_sink {
        if cfg_delta.has_after_cfg_sinks {
            match cfg_delta.added_bounds_relation {
                GuardSinkRelation::Dominates => {
                    join_fact(&mut facts.numeric, 2);
                    evidence
                        .insert("added bounds/sign check dominating a memory operation".into());
                }
                GuardSinkRelation::Gates => {
                    join_fact(&mut facts.numeric, 2);
                    evidence.insert("added bounds/sign check gating a memory operation".into());
                }
                GuardSinkRelation::None => {}
            }
        } else {
            join_fact(&mut facts.numeric, 2);
            evidence.insert("added bounds/sign check in a function with a memory operation".into());
        }
    }
    if removed_bounds_branch && existing_memory_sink {
        if cfg_delta.has_before_cfg_sinks {
            match cfg_delta.removed_bounds_relation {
                GuardSinkRelation::Dominates => {
                    join_fact(&mut facts.numeric, 2);
                    evidence
                        .insert("removed bounds/sign check dominating a memory operation".into());
                }
                GuardSinkRelation::Gates => {
                    join_fact(&mut facts.numeric, 2);
                    evidence.insert("removed bounds/sign check gating a memory operation".into());
                }
                GuardSinkRelation::None => {}
            }
        } else {
            join_fact(&mut facts.numeric, 2);
            evidence
                .insert("removed bounds/sign check in a function with a memory operation".into());
        }
    }
    // CFG-aware signals that survive flat multiset normalization:
    // - reordered checks (dominance flip over a memory sink)
    // - retargeted conditional branches guarding a memory sink
    let cfg_structural_delta = cfg_delta.reordered_guard_dominates_sink
        || cfg_delta.removed_dominating_guard
        || cfg_delta.retargeted_branch_guards_sink;
    if cfg_delta.reordered_guard_dominates_sink {
        join_fact(&mut facts.guard, 2);
        join_fact(&mut facts.numeric, 2);
        evidence.insert("reordered guard to dominate a memory operation".into());
    }
    if cfg_delta.removed_dominating_guard {
        join_fact(&mut facts.guard, 2);
        join_fact(&mut facts.numeric, 2);
        evidence.insert("guard no longer dominates a memory operation".into());
    }
    if cfg_delta.retargeted_branch_guards_sink {
        join_fact(&mut facts.guard, 2);
        join_fact(&mut facts.numeric, 2);
        evidence.insert("retargeted conditional branch guarding a memory operation".into());
    }
    // Changing signedness across the delta (signed <-> unsigned branch,
    // sign-extend <-> zero-extend, signed <-> unsigned division or right shift)
    // is direct integer-signedness evidence even without a named sink.
    let signedness_branch_change = has_opposite_pair(
        &removed_instructions,
        &added_instructions,
        is_signed_bounds_branch,
        is_unsigned_bounds_branch,
    );
    let signedness_extend_change = has_opposite_pair(
        &removed_instructions,
        &added_instructions,
        is_sign_extend_instruction,
        is_zero_extend_instruction,
    );
    let signedness_arith_change = has_opposite_pair(
        &removed_instructions,
        &added_instructions,
        is_signed_div_instruction,
        is_unsigned_div_instruction,
    ) || has_opposite_pair(
        &removed_instructions,
        &added_instructions,
        is_arithmetic_shift_instruction,
        is_logical_shift_instruction,
    );
    if signedness_branch_change {
        join_fact(&mut facts.numeric, 2);
        evidence.insert("changed comparison signedness (signed/unsigned branch)".into());
    }
    if signedness_extend_change {
        join_fact(&mut facts.numeric, 2);
        evidence.insert("changed integer signedness (sign/zero extension)".into());
    }
    if signedness_arith_change {
        join_fact(&mut facts.numeric, 2);
        evidence.insert("changed integer signedness (signed/unsigned arithmetic)".into());
    }
    let direct_facts = facts.clone();
    // A bounds check added or removed around an unchanged copy is a common
    // memory-safety change, even when the copy itself is not part of the delta.
    // Record the existing sink as context only: the guard is not proven to dominate it.
    let added_guard = added_instructions
        .iter()
        .any(|instruction| is_guard_instruction(instruction));
    let removed_guard = removed_instructions
        .iter()
        .any(|instruction| is_guard_instruction(instruction));
    if added_guard && existing_memory_sink {
        if cfg_delta.has_after_cfg_sinks {
            match cfg_delta.added_guard_relation {
                GuardSinkRelation::Dominates => {
                    join_fact(&mut facts.memory, 1);
                    evidence.insert("added guard dominating an existing memory operation".into());
                }
                GuardSinkRelation::Gates => {
                    join_fact(&mut facts.memory, 1);
                    evidence.insert("added guard gating an existing memory operation".into());
                }
                GuardSinkRelation::None => {}
            }
        } else {
            join_fact(&mut facts.memory, 1);
            evidence.insert("added guard in a function with an existing memory operation".into());
        }
    }
    if removed_guard && existing_memory_sink {
        if cfg_delta.has_before_cfg_sinks {
            match cfg_delta.removed_guard_relation {
                GuardSinkRelation::Dominates => {
                    join_fact(&mut facts.memory, 1);
                    evidence.insert("removed guard dominating an existing memory operation".into());
                }
                GuardSinkRelation::Gates => {
                    join_fact(&mut facts.memory, 1);
                    evidence.insert("removed guard gating an existing memory operation".into());
                }
                GuardSinkRelation::None => {}
            }
        } else {
            join_fact(&mut facts.memory, 1);
            evidence.insert("removed guard in a function with an existing memory operation".into());
        }
    }
    if cfg_structural_delta {
        join_fact(&mut facts.memory, 1);
    }
    if (signedness_branch_change || signedness_extend_change || signedness_arith_change)
        && existing_memory_sink
    {
        join_fact(&mut facts.memory, 1);
        evidence.insert("changed integer signedness in a function with a memory operation".into());
    }
    // Strings describe context, not verified operations or trust boundaries.
    // Track string-delta facts separately from unchanged function names so a
    // direct guard paired with newly added/removed auth-state strings can be
    // distinguished from an unchanged security-sensitive function name.
    let mut delta_string_facts = SecurityFacts::default();
    if !added_strings.is_empty() {
        let mut labels = BTreeSet::new();
        for string in &added_strings {
            observe(&mut delta_string_facts, &mut labels, string, 1);
        }
        join_facts(&mut facts, &delta_string_facts);
        evidence.extend(
            labels
                .into_iter()
                .map(|label| format!("added string context: {label}")),
        );
    }
    if !removed_strings.is_empty() {
        let mut labels = BTreeSet::new();
        for string in removed_strings {
            observe(&mut delta_string_facts, &mut labels, string, 1);
        }
        join_facts(&mut facts, &delta_string_facts);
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
        && !cfg_structural_delta
    {
        counter.insert("no semantic delta evidence was extracted".into());
    }
    Node {
        address: after.address,
        facts,
        direct_facts,
        delta_string_facts,
        propagated_facts: SecurityFacts::default(),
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

fn join_facts(target: &mut SecurityFacts, source: &SecurityFacts) {
    join_fact(&mut target.authentication, source.authentication);
    join_fact(&mut target.protocol_state, source.protocol_state);
    join_fact(&mut target.error_semantics, source.error_semantics);
    join_fact(&mut target.external_input, source.external_input);
    join_fact(&mut target.identity_authority, source.identity_authority);
    join_fact(&mut target.capability, source.capability);
    join_fact(&mut target.memory, source.memory);
    join_fact(&mut target.numeric, source.numeric);
    join_fact(&mut target.guard, source.guard);
    join_fact(&mut target.cryptography, source.cryptography);
    join_fact(&mut target.maintenance, source.maintenance);
}

fn score(
    facts: &SecurityFacts,
    direct: &SecurityFacts,
    delta_strings: &SecurityFacts,
    propagated: &SecurityFacts,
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
    // A direct guard paired with newly added/removed auth-protocol-state
    // strings (3 independent delta string dimensions) is strong auth-state
    // patch evidence even when the patch does not introduce a new named call.
    let delta_auth_string = present(delta_strings.authentication)
        && present(delta_strings.protocol_state)
        && (present(delta_strings.error_semantics)
            || present(delta_strings.external_input)
            || present(delta_strings.cryptography));
    let direct_auth_state = direct.authentication == 2
        || direct.protocol_state == 2
        || direct.error_semantics == 2
        || (direct.guard == 2 && delta_auth_string);
    let direct_authority =
        direct.identity_authority == 2 || direct.capability == 2 || direct.external_input == 2;
    let direct_memory = direct.memory == 2 || direct.numeric == 2 || direct.external_input == 2;
    let strong_auth_state = auth_state && direct_auth_state;
    let strong_authority = authority_capability && direct_authority;
    let strong_memory = memory_boundary && direct_memory;

    // Pattern-specific propagation support: strictly monotone in both local
    // and neighbor facts, and prevents unrelated neighbor dimensions from
    // boosting an uninvolved local pattern.
    let propagated_auth_state = auth_state
        && (present(propagated.authentication)
            || present(propagated.protocol_state)
            || present(propagated.error_semantics));
    let propagated_authority = authority_capability
        && (present(propagated.identity_authority)
            || present(propagated.capability)
            || present(propagated.external_input));
    let propagated_memory = memory_boundary
        && (present(propagated.memory)
            || present(propagated.numeric)
            || present(propagated.external_input));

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
    } else if propagated_auth_state || propagated_authority || propagated_memory {
        linear.max(0.58)
    } else {
        linear
    };
    let positive = value >= 0.30;
    let strong = strong_auth_state || strong_authority || strong_memory;
    // Strong security patterns stay Strong even when the patch also touches
    // logging/diagnostics (counter_evidence still notes the maintenance overlap),
    // while weaker Possible matches with maintenance overlap become Conflicting.
    let state = if strong {
        SecurityRelevanceState::Strong
    } else if positive && facts.maintenance == 2 {
        SecurityRelevanceState::Conflicting
    } else if positive {
        SecurityRelevanceState::Possible
    } else {
        SecurityRelevanceState::Unknown
    };
    (state, value)
}

fn assessment(node: &Node) -> SecurityAssessment {
    let empty = SecurityFacts::default();
    let (state, score_value) = score(
        &node.facts,
        &node.direct_facts,
        &node.delta_string_facts,
        &node.propagated_facts,
    );
    let (_, direct_score) = score(&node.direct_facts, &node.direct_facts, &empty, &empty);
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
            node.propagated |= transfer(&direct[neighbor], &mut node.propagated_facts);
        }
        join_facts(&mut node.facts, &node.propagated_facts);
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
    fn vocabulary_word_boundaries_and_camel_case() {
        // Short terms must not match inside unrelated words or extensions.
        for (text, vocab) in [
            ("bl\u{1f}_pthread_mutex_lock", CAPABILITY),
            ("cpuid", IDENTITY),
            ("path traversal", CRYPTO),
            ("load_profile", CAPABILITY),
            ("copyright 2026", CAPABILITY),
            ("author_name", AUTH),
            ("AuthorName", AUTH),
            ("sql_statement", STATE),
            ("is_ready", CAPABILITY),
            ("freeze_state", MEMORY),
            ("CPUID", IDENTITY),
            ("PTHREAD_MUTEX", CAPABILITY),
            ("bl\u{1f}ptrace", MAINTENANCE),
            ("bl\u{1f}ktrace", MAINTENANCE),
            ("bl\u{1f}rename", MAINTENANCE),
            ("assigned_value", NUMERIC),
            ("designed_for", NUMERIC),
        ] {
            assert!(!contains_any(text, vocab), "unexpected match for {text}");
        }
        // Genuine snake_case, CamelCase, acronym+Word, and prefixed terms must match.
        for (text, vocab) in [
            ("bl\u{1f}_read", CAPABILITY),
            ("bl\u{1f}_getuid", IDENTITY),
            ("call\u{1f}chroot", IDENTITY),
            ("readfile", CAPABILITY),
            ("rsa_verify", CRYPTO),
            ("copy_record", CAPABILITY),
            ("copyright 2026", MAINTENANCE),
            ("free_buffer", MEMORY),
            ("already_freed", MEMORY),
            ("use_after_freed", MEMORY),
            ("SaveAdvertisedAuthTypes", AUTH),
            ("SendRSAResponse", CRYPTO),
            ("HandleViewerAuthenticationMessages", AUTH),
            ("CreateFileW", CAPABILITY),
            ("ExFreePool", MEMORY),
            ("HTTPAuth", AUTH),
            ("SSLFree", MEMORY),
            ("XMLFile", CAPABILITY),
            ("TLSState", STATE),
            ("LogTraceEvent", MAINTENANCE),
            ("signed_len", NUMERIC),
            ("isSigned", NUMERIC),
            ("unsigned_index", NUMERIC),
        ] {
            assert!(contains_any(text, vocab), "expected match for {text}");
        }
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
    fn guard_and_overflow_instruction_classification() {
        for mnemonic in [
            "je", "jne", "jg", "jbe", "jae", "cmp", "test", "b.eq", "cbz", "cbnz",
            "cmn", "tst", "ccmp", "csel", "cset", "cmovae", "setne", "jo", "b.vs",
        ] {
            let mut facts = SecurityFacts::default();
            observe_instruction(&mut facts, &mut BTreeSet::new(), mnemonic);
            assert_eq!(facts.guard, 2, "{mnemonic} should set guard=2");
            assert!(
                is_guard_instruction(&format!("{mnemonic}\u{1f}target")),
                "{mnemonic} should be classified as a guard instruction"
            );
        }
        for mnemonic in ["jo", "jno", "b.vs", "b.vc"] {
            let mut facts = SecurityFacts::default();
            observe_instruction(&mut facts, &mut BTreeSet::new(), mnemonic);
            assert_eq!(facts.numeric, 2, "{mnemonic} should set numeric=2");
        }
        for mnemonic in ["b", "br", "bl", "blr", "bic", "bfi", "jmp", "jmpq", "jmpl", "j", "jr", "jal", "jalr"] {
            let mut facts = SecurityFacts::default();
            observe_instruction(&mut facts, &mut BTreeSet::new(), mnemonic);
            assert_eq!(facts.guard, 0, "{mnemonic} should not set guard");
            assert!(
                !is_guard_instruction(&format!("{mnemonic}\u{1f}target")),
                "{mnemonic} should not be classified as a guard instruction"
            );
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
    fn build_root_path_masking_and_policy_context() {
        assert_eq!(
            context_key("BuildRoots/4~CT03ugDqWrVC6SsR-fIDPVcgjo35Rmzwet0V3Yg/x/TemporaryDirectory.zSpBnw/a.c"),
            "BuildRoots/<generated>/x/TemporaryDirectory.<generated>/a.c"
        );
        assert_eq!(
            context_key("/nix/store/0c7f3a9d2b8e41f6a5d9c3e7b1f0a2d4-openssl-3.0/lib"),
            "/nix/store/<generated>-openssl-3.0/lib"
        );
        assert_eq!(context_key("/etc/AuthV1Policy"), "/etc/AuthV1Policy");
        assert_eq!(context_key("/opt/arm64e/x86_64/UTF8String.m"), "/opt/arm64e/x86_64/UTF8String.m");
        assert_eq!(context_key("BuildRoots 4~CT03ugDqWrVC6SsR"), "BuildRoots 4~CT03ugDqWrVC6SsR");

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
        assert!(matches[0].security.evidence.iter().all(|s| !s.contains("string context:")));
        assert!(matches[0].security.counter_evidence.iter().any(|s| s == "no semantic delta evidence was extracted"));

        // Different source file in same build root is still a change.
        let moved = new_path.replace("DaemonRPCMessageHandler.c", "AuthenticationHandler.c");
        let before = function(1, "worker", &[("ret", "")], &[&old_path]);
        let after = function(2, "worker", &[("ret", "")], &[&moved]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert!(matches[0].security.evidence.iter().any(|s| s.starts_with("added string context:")));

        // Versioned policy paths retain security context.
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
    fn maintenance_and_wpp_trace_handling() {
        // Maintenance-only delta is not promoted.
        let before = function(1, "worker", &[("mov", "x0")], &[]);
        let after = function(2, "worker", &[("mov", "x0"), ("bl", "logger")], &["debug logging metric"]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Unknown);

        // Generated WPP trace GUID churn does not veto security evidence.
        let before = function(
            1,
            "Dot11Translate80211ToEthernetNdisPacket",
            &[("mov", "x0"), ("lea", "WPP_d606735c9a8dbdba9f6da3deef1e980d_Traceguids")],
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
        assert!(!matches[0].security.evidence.iter().any(|v| v.ends_with("maintenance-only vocabulary")));
        assert!(!matches[0].security.counter_evidence.iter().any(|v| v.contains("maintenance")));

        // Ordinary trace delta still counts as maintenance.
        let before = function(1, "worker", &[("mov", "x0")], &[]);
        let after = function(2, "worker", &[("mov", "x0"), ("bl", "TraceSecurityState")], &[]);
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert!(matches[0].security.evidence.iter().any(|v| v.ends_with("maintenance-only vocabulary")));

        // A Strong security patch that also adds logging stays Strong (not hidden
        // from Security: strong) while retaining maintenance counter-evidence.
        let before = function(1, "HandleAuthTypeMessage", &[("mov", "x0")], &[]);
        let after = function(
            2,
            "HandleAuthTypeMessage",
            &[("mov", "x0"), ("cmp", "auth_state"), ("bl", "debug_logger")],
            &["selected authentication type was not advertised by server"],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(matches[0]
            .security
            .counter_evidence
            .iter()
            .any(|v| v.contains("maintenance")));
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
        let empty = SecurityFacts::default();
        let prop = SecurityFacts {
            authentication: 1,
            ..Default::default()
        };
        let (_, plain) = score(&direct, &direct, &empty, &empty);
        let (_, propagated) = score(&direct, &direct, &empty, &prop);
        assert!(
            propagated >= plain,
            "propagated ({propagated}) must not be less than plain ({plain})"
        );
        // Joining additional positive facts must never reduce score.
        let mut richer = direct.clone();
        richer.external_input = 2;
        let (_, richer_score) = score(&richer, &richer, &empty, &prop);
        assert!(richer_score >= propagated);
    }

    #[test]
    fn guard_plus_added_auth_state_strings_is_strong_without_named_callee() {
        let before = function(1, "HandleViewerAuthenticationMessages", &[("mov", "x0")], &[]);
        let after = function(
            2,
            "HandleViewerAuthenticationMessages",
            &[("mov", "x0"), ("cmp", "w8, #0"), ("b.ne", "0x2010")],
            &["selected authentication type was not advertised by server"],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(matches[0].security.score >= 0.9);
    }

    #[test]
    fn inline_memory_write_loop_with_bounds_check_is_strong_without_memcpy_call() {
        use crate::types::BasicBlockInfo;

        // Binary Ninja splits x86 memory operands into individual tokens.
        let store_insn = InstructionInfo {
            mnemonic: "mov".into(),
            operands: vec![
                "dword".into(),
                "[".into(),
                "rcx".into(),
                "+".into(),
                "rax".into(),
                "*".into(),
                "4".into(),
                "]".into(),
                "edx".into(),
            ],
            ..Default::default()
        };
        let stack_insn = InstructionInfo {
            mnemonic: "mov".into(),
            operands: vec![
                "dword".into(),
                "[".into(),
                "rsp".into(),
                "+".into(),
                "0x10".into(),
                "]".into(),
                "edx".into(),
            ],
            ..Default::default()
        };
        let loop_block = BasicBlockInfo {
            address: 0x1010,
            edges: vec![0x1010],
            instructions: vec![store_insn.clone()],
            instruction_count: 1,
            ..Default::default()
        };
        let before = FunctionInfo {
            address: 0x1000,
            name: "Blend_sRGB_24_Fast".into(),
            basic_blocks: vec![loop_block.clone()],
            instructions: vec![store_insn.clone()],
            ..Default::default()
        };
        let mut after = before.clone();
        after.address = 0x2000;
        after.instructions.push(InstructionInfo {
            mnemonic: "cmp".into(),
            operands: vec!["r8d".into(), "0".into()],
            ..Default::default()
        });
        after.instructions.push(InstructionInfo {
            mnemonic: "jle".into(),
            operands: vec!["0x2040".into()],
            ..Default::default()
        });
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.facts.numeric, 2);
        assert_eq!(matches[0].security.facts.memory, 1);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);

        // Negative control: stack-only loop must not be treated as a buffer write sink.
        let stack_before = FunctionInfo {
            address: 0x3000,
            name: "stack_counter".into(),
            basic_blocks: vec![BasicBlockInfo {
                address: 0x3010,
                edges: vec![0x3010],
                instructions: vec![stack_insn.clone()],
                instruction_count: 1,
                ..Default::default()
            }],
            instructions: vec![stack_insn],
            ..Default::default()
        };
        let mut stack_after = stack_before.clone();
        stack_after.address = 0x4000;
        stack_after.instructions.push(InstructionInfo {
            mnemonic: "jle".into(),
            operands: vec!["0x4040".into()],
            ..Default::default()
        });
        let mut stack_matches = vec![changed(&stack_before, &stack_after)];
        assess_diff(&[stack_before], &[stack_after], &mut stack_matches);
        assert_eq!(stack_matches[0].security.facts.memory, 0);
        assert_eq!(stack_matches[0].security.state, SecurityRelevanceState::Unknown);
    }

    #[test]
    fn propagation_is_monotone_and_pattern_specific() {
        // Adding local string context that overlaps a neighbor's propagated
        // fact must never reduce the node's score.
        let old_neighbor = function(1, "helper", &[("mov", "x0")], &[]);
        let mut neighbor = function(11, "helper", &[("mov", "x0"), ("bl", "next_state")], &[]);
        neighbor.callers = vec![12];

        let old_caller = function(2, "caller", &[("mov", "x0")], &[]);
        let mut caller_less = function(
            12,
            "caller",
            &[("mov", "x0"), ("cbz", "x0"), ("bl", "create_file")],
            &["auth failed"],
        );
        caller_less.callees = vec![11];

        let mut caller_more = caller_less.clone();
        caller_more.strings.push("protocol state".into());

        let mut m_less = vec![
            changed(&old_neighbor, &neighbor),
            changed(&old_caller, &caller_less),
        ];
        assess_diff(
            &[old_neighbor.clone(), old_caller.clone()],
            &[neighbor.clone(), caller_less],
            &mut m_less,
        );

        let mut m_more = vec![
            changed(&old_neighbor, &neighbor),
            changed(&old_caller, &caller_more),
        ];
        assess_diff(&[old_neighbor, old_caller], &[neighbor, caller_more], &mut m_more);

        assert!(m_less[1].security.propagated);
        assert!(m_more[1].security.propagated);
        assert!(
            m_more[1].security.score >= m_less[1].security.score,
            "adding local context dropped score {} -> {}",
            m_less[1].security.score,
            m_more[1].security.score
        );

        // An unrelated neighbor fact (cryptography) must not boost a local
        // auth_state pattern to the 0.58 propagated-pattern floor.
        let old_crypto = function(3, "crypto_helper", &[("mov", "x0")], &[]);
        let mut crypto_neighbor =
            function(13, "crypto_helper", &[("mov", "x0"), ("bl", "aes_encrypt")], &[]);
        crypto_neighbor.callers = vec![14];
        let old_local = function(4, "local_caller", &[("mov", "x0")], &[]);
        let mut local_caller = function(
            14,
            "local_caller",
            &[("mov", "x0"), ("cbz", "x0"), ("bl", "create_file")],
            &["auth state"],
        );
        local_caller.callees = vec![13];
        let mut m_unrelated = vec![
            changed(&old_crypto, &crypto_neighbor),
            changed(&old_local, &local_caller),
        ];
        assess_diff(
            &[old_crypto, old_local],
            &[crypto_neighbor, local_caller],
            &mut m_unrelated,
        );
        assert!(m_unrelated[1].security.propagated);
        assert!(
            m_unrelated[1].security.score < 0.58,
            "unrelated crypto neighbor should not boost auth_state to 0.58 (got {})",
            m_unrelated[1].security.score
        );
    }

    #[test]
    fn signed_and_removed_bounds_checks_on_memcpy_are_strong() {
        // Added signed negative-length check before existing memcpy.
        let mut before = function(1, "sub_1000", &[("bl", "___memcpy_chk"), ("ret", "")], &[]);
        before.instructions[0].operand_types = vec![67];
        let mut after = function(
            2,
            "sub_2000",
            &[
                ("cmp", "w2, #0"),
                ("b.lt", "0x2010"),
                ("bl", "___memcpy_chk"),
                ("ret", ""),
            ],
            &[],
        );
        after.instructions[2].operand_types = vec![67];
        let mut matches = vec![changed(&before, &after)];
        assess_diff(
            std::slice::from_ref(&before),
            std::slice::from_ref(&after),
            &mut matches,
        );
        assert_eq!(matches[0].security.facts.numeric, 2);
        assert_eq!(matches[0].security.facts.memory, 1);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);

        // Removed bounds check (regression) around existing memcpy.
        let mut rev_matches = vec![changed(&after, &before)];
        assess_diff(&[after], &[before], &mut rev_matches);
        assert_eq!(rev_matches[0].security.facts.numeric, 2);
        assert_eq!(rev_matches[0].security.facts.memory, 1);
        assert_eq!(rev_matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(rev_matches[0]
            .security
            .evidence
            .iter()
            .any(|s| s.starts_with("removed bounds/sign check")));
    }

    #[test]
    fn signedness_changes_set_direct_numeric_evidence() {
        // Signed branch -> unsigned branch (e.g. `int` -> `size_t` bounds check)
        // in a stripped function with a memcpy sink.
        let mut before = function(
            1,
            "sub_1000",
            &[
                ("cmp", "eax, 0x40"),
                ("jle", "0x1010"),
                ("call", "memcpy"),
                ("ret", ""),
            ],
            &[],
        );
        before.instructions[2].operand_types = vec![67];
        let mut after = function(
            2,
            "sub_2000",
            &[
                ("cmp", "eax, 0x40"),
                ("jbe", "0x2010"),
                ("call", "memcpy"),
                ("ret", ""),
            ],
            &[],
        );
        after.instructions[2].operand_types = vec![67];
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.facts.numeric, 2);
        assert_eq!(matches[0].security.facts.guard, 2);
        assert_eq!(matches[0].security.facts.memory, 1);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(matches[0]
            .security
            .evidence
            .iter()
            .any(|s| s.contains("comparison signedness")));

        // Sign-extension -> zero-extension (`movsx` -> `movzx`) without a named sink.
        let before_ext = function(3, "sub_3000", &[("movsx", "rax, ecx"), ("ret", "")], &[]);
        let after_ext = function(4, "sub_4000", &[("movzx", "eax, cx"), ("ret", "")], &[]);
        let mut ext_matches = vec![changed(&before_ext, &after_ext)];
        assess_diff(&[before_ext], &[after_ext], &mut ext_matches);
        assert_eq!(ext_matches[0].security.facts.numeric, 2);
        assert!(ext_matches[0]
            .security
            .evidence
            .iter()
            .any(|s| s.contains("sign/zero extension")));

        // Signed shift -> unsigned shift (`sar` -> `shr`).
        let before_sh = function(5, "sub_5000", &[("sar", "eax, 2"), ("ret", "")], &[]);
        let after_sh = function(6, "sub_6000", &[("shr", "eax, 2"), ("ret", "")], &[]);
        let mut sh_matches = vec![changed(&before_sh, &after_sh)];
        assess_diff(&[before_sh], &[after_sh], &mut sh_matches);
        assert_eq!(sh_matches[0].security.facts.numeric, 2);
        assert!(sh_matches[0]
            .security
            .evidence
            .iter()
            .any(|s| s.contains("signed/unsigned arithmetic")));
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

    type BlockSpec<'a> = (u64, &'a [(&'a str, &'a str)], &'a [u64]);

    fn cfg_function(address: u64, name: &str, blocks: &[BlockSpec<'_>]) -> FunctionInfo {
        let mut basic_blocks = Vec::with_capacity(blocks.len());
        let mut instructions = Vec::new();
        for &(bb_addr, insns, edges) in blocks {
            let mut bb_insns = Vec::with_capacity(insns.len());
            for (i, &(mnemonic, operand)) in insns.iter().enumerate() {
                let ins = InstructionInfo {
                    address: bb_addr + (i as u64) * 4,
                    mnemonic: mnemonic.into(),
                    operands: if operand.is_empty() {
                        Vec::new()
                    } else {
                        vec![operand.into()]
                    },
                    ..Default::default()
                };
                instructions.push(ins.clone());
                bb_insns.push(ins);
            }
            basic_blocks.push(crate::BasicBlockInfo {
                address: bb_addr,
                edges: edges.to_vec(),
                instruction_count: bb_insns.len(),
                instructions: bb_insns,
                ..Default::default()
            });
        }
        FunctionInfo {
            address,
            name: name.into(),
            instruction_count: instructions.len(),
            basic_blocks,
            instructions,
            ..Default::default()
        }
    }

    #[test]
    fn dominator_check_distinguishes_dominating_guard_from_post_sink_check() {
        // Dominating guard: entry(guard) -> sink(memcpy) / exit.
        let before = cfg_function(
            0x1000,
            "sub_1000",
            &[
                (0x1000, &[("mov", "x0, x1")], &[0x1010]),
                (0x1010, &[("bl", "memcpy")], &[0x1020]),
                (0x1020, &[("ret", "")], &[]),
            ],
        );
        let after_dom = cfg_function(
            0x2000,
            "sub_2000",
            &[
                (0x2000, &[("mov", "x0, x1"), ("cmp", "x2, 0x40"), ("b.hi", "0x2020")], &[0x2010, 0x2020]),
                (0x2010, &[("bl", "memcpy")], &[0x2020]),
                (0x2020, &[("ret", "")], &[]),
            ],
        );
        let mut dom_matches = vec![changed(&before, &after_dom)];
        assess_diff(std::slice::from_ref(&before), &[after_dom], &mut dom_matches);
        assert_eq!(dom_matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(dom_matches[0]
            .security
            .evidence
            .iter()
            .any(|e| e == "added bounds/sign check dominating a memory operation"));

        // Post-sink unrelated check: entry -> sink(memcpy) -> late_check(b.hi) -> exit.
        // The added bounds branch cannot reach the memory sink, so it must NOT be Strong.
        let after_post = cfg_function(
            0x3000,
            "sub_3000",
            &[
                (0x3000, &[("mov", "x0, x1")], &[0x3010]),
                (0x3010, &[("bl", "memcpy")], &[0x3020]),
                (0x3020, &[("cmp", "x3, 5"), ("b.hi", "0x3030")], &[0x3030, 0x3040]),
                (0x3030, &[("mov", "x0, 1")], &[0x3040]),
                (0x3040, &[("ret", "")], &[]),
            ],
        );
        let mut post_matches = vec![changed(&before, &after_post)];
        assess_diff(&[before], &[after_post], &mut post_matches);
        assert_ne!(post_matches[0].security.state, SecurityRelevanceState::Strong);
        assert_eq!(post_matches[0].security.facts.numeric, 0);
        assert_eq!(post_matches[0].security.facts.memory, 0);
    }

    #[test]
    fn reordered_guard_dominance_flip_is_detected_with_zero_multiset_delta() {
        // Before: entry -> sink(memcpy) -> guard(cmp/b.hi -> err / ok) -> ret.
        // After:  entry -> guard(cmp/b.hi -> err / sink) -> sink(memcpy) -> ret.
        // Identical instruction multiset, but guard now dominates memcpy.
        let before = cfg_function(
            0x1000,
            "sub_1000",
            &[
                (0x1000, &[("mov", "x0, x1")], &[0x1010]),
                (0x1010, &[("bl", "memcpy")], &[0x1020]),
                (0x1020, &[("cmp", "x2, 0x40"), ("b.hi", "0x1030")], &[0x1030, 0x1040]),
                (0x1030, &[("mov", "x0, -1"), ("ret", "")], &[]),
                (0x1040, &[("mov", "x0, 0"), ("ret", "")], &[]),
            ],
        );
        let after = cfg_function(
            0x2000,
            "sub_2000",
            &[
                (0x2000, &[("mov", "x0, x1")], &[0x2010]),
                (0x2010, &[("cmp", "x2, 0x40"), ("b.hi", "0x2030")], &[0x2030, 0x2020]),
                (0x2020, &[("bl", "memcpy")], &[0x2040]),
                (0x2030, &[("mov", "x0, -1"), ("ret", "")], &[]),
                (0x2040, &[("mov", "x0, 0"), ("ret", "")], &[]),
            ],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(
            std::slice::from_ref(&before),
            std::slice::from_ref(&after),
            &mut matches,
        );
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(matches[0]
            .security
            .evidence
            .iter()
            .any(|e| e == "reordered guard to dominate a memory operation"));
        assert!(matches[0].security.counter_evidence.is_empty());

        // Reverse direction (regression): guard no longer dominates memcpy.
        let mut rev_matches = vec![changed(&after, &before)];
        assess_diff(&[after], &[before], &mut rev_matches);
        assert_eq!(rev_matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(rev_matches[0]
            .security
            .evidence
            .iter()
            .any(|e| e == "guard no longer dominates a memory operation"));
    }

    #[test]
    fn retargeted_conditional_branch_to_error_block_is_detected_with_zero_multiset_delta() {
        // Before: entry(cmp/b.hi) jumps to fallthrough_ok (0x1010) or sink (0x1020).
        // After:  entry(cmp/b.hi) redirects the taken edge to error_ret (0x2030), bypassing sink.
        let before = cfg_function(
            0x1000,
            "sub_1000",
            &[
                (0x1000, &[("cmp", "x2, 0x40"), ("b.hi", "0x1010")], &[0x1010, 0x1020]),
                (0x1010, &[("add", "x2, x2, 1")], &[0x1020]),
                (0x1020, &[("bl", "memcpy")], &[0x1030]),
                (0x1030, &[("mov", "x0, -1"), ("ret", "")], &[]),
            ],
        );
        let after = cfg_function(
            0x2000,
            "sub_2000",
            &[
                (0x2000, &[("cmp", "x2, 0x40"), ("b.hi", "0x2030")], &[0x2030, 0x2020]),
                (0x2010, &[("add", "x2, x2, 1")], &[0x2020]),
                (0x2020, &[("bl", "memcpy")], &[0x2030]),
                (0x2030, &[("mov", "x0, -1"), ("ret", "")], &[]),
            ],
        );
        let mut matches = vec![changed(&before, &after)];
        assess_diff(&[before], &[after], &mut matches);
        assert_eq!(matches[0].security.state, SecurityRelevanceState::Strong);
        assert!(matches[0]
            .security
            .evidence
            .iter()
            .any(|e| e == "retargeted conditional branch guarding a memory operation"));
        assert!(matches[0].security.counter_evidence.is_empty());
    }
}

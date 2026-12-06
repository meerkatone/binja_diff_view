#include "patchsignature.h"

#include <algorithm>
#include <cctype>
#include <initializer_list>
#include <string_view>

namespace bn_graph_diff {

namespace {

std::string lower(std::string value)
{
	std::transform(value.begin(), value.end(), value.begin(),
	    [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
	return value;
}

bool isWordStartTerm(std::string_view needle)
{
	return needle == "read" || needle == "uid" || needle == "gid" || needle == "rsa"
	    || needle == "srp" || needle == "vnc" || needle == "tls" || needle == "root"
	    || needle == "user" || needle == "file" || needle == "copy" || needle == "step"
	    || needle == "auth" || needle == "free" || needle == "state" || needle == "valid";
}

bool excludedFalseExtension(std::string_view rest, std::string_view needle)
{
	if (needle == "copy")
		return rest.starts_with("copyright");
	if (needle == "auth")
		return rest.starts_with("author");
	if (needle == "read")
		return rest.starts_with("ready");
	if (needle == "free")
		return rest.starts_with("freez") || rest.starts_with("freed");
	if (needle == "state")
		return rest.starts_with("statement");
	return false;
}

bool containsTerm(std::string_view lowerText, std::string_view rawText, std::string_view needle)
{
	if (!isWordStartTerm(needle))
		return lowerText.find(needle) != std::string_view::npos;
	const bool sameLen = lowerText.size() == rawText.size();
	size_t pos = 0;
	while ((pos = lowerText.find(needle, pos)) != std::string_view::npos)
	{
		bool atWordStart = pos == 0
		    || !std::isalpha(static_cast<unsigned char>(lowerText[pos - 1]));
		if (!atWordStart && sameLen)
		{
			const auto prev = static_cast<unsigned char>(rawText[pos - 1]);
			const auto curr = static_cast<unsigned char>(rawText[pos]);
			atWordStart = std::islower(prev) && std::isupper(curr);
		}
		if (atWordStart && !excludedFalseExtension(lowerText.substr(pos), needle))
			return true;
		pos += 1;
	}
	return false;
}

bool containsAny(const std::string& lowerText, const std::string& rawText,
	std::initializer_list<std::string_view> needles)
{
	return std::any_of(needles.begin(), needles.end(),
	    [&lowerText, &rawText](std::string_view needle) {
		    return containsTerm(lowerText, rawText, needle);
	    });
}

bool containsRelationalComparison(std::string_view text)
{
	if (text.find("==") != std::string_view::npos
	    || text.find("!=") != std::string_view::npos
	    || text.find("<=") != std::string_view::npos
	    || text.find(">=") != std::string_view::npos)
		return true;
	for (size_t i = 0; i < text.size(); ++i)
	{
		const char ch = text[i];
		if (ch != '<' && ch != '>')
			continue;
		const char prev = i > 0 ? text[i - 1] : '\0';
		const char next = i + 1 < text.size() ? text[i + 1] : '\0';
		// Exclude pointer dereference `->`, bit shifts `<<`/`>>`, and
		// non-spaced template brackets `foo<T>`.
		if (ch == '>' && prev == '-')
			continue;
		if (next == ch || prev == ch)
			continue;
		if (prev == ' ' || next == ' ')
			return true;
	}
	return false;
}

bool isNonTrivialConstantChange(const std::string& tagged)
{
	const auto colon = tagged.find(':');
	std::string_view value = colon == std::string::npos
	    ? std::string_view(tagged)
	    : std::string_view(tagged).substr(colon + 1);
	while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())))
		value.remove_prefix(1);
	while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())))
		value.remove_suffix(1);
	if (value.starts_with('#'))
		value.remove_prefix(1);
	return value != "0" && value != "1" && value != "0x0" && value != "0x1" && value != "-1";
}

void appendUnique(std::vector<std::string>& values, const std::string& value)
{
	if (std::find(values.begin(), values.end(), value) == values.end())
		values.push_back(value);
}

struct SecurityEvidenceLattice
{
	bool guard = false;
	bool memoryOrLifetime = false;
	bool authorization = false;
	bool trustBoundary = false;
	bool numericRisk = false;
	bool securityContext = false;
	bool authentication = false;
	bool protocolState = false;
	bool errorSemantics = false;
	bool identityAuthority = false;
	bool capability = false;
	bool maintenanceContext = false;

	void join(const SecurityEvidenceLattice& other)
	{
		guard |= other.guard;
		memoryOrLifetime |= other.memoryOrLifetime;
		authorization |= other.authorization;
		trustBoundary |= other.trustBoundary;
		numericRisk |= other.numericRisk;
		securityContext |= other.securityContext;
		authentication |= other.authentication;
		protocolState |= other.protocolState;
		errorSemantics |= other.errorSemantics;
		identityAuthority |= other.identityAuthority;
		capability |= other.capability;
		maintenanceContext |= other.maintenanceContext;
	}
};

SecurityEvidenceLattice factsFor(const std::string& rawText)
{
	const std::string text = lower(rawText);
	SecurityEvidenceLattice facts;
	facts.guard = containsAny(text, rawText, {"if (", "if ", "cmp", "cbz", "cbnz", "tbz", "tbnz",
	    "check", "valid", "guard", "reject", "fail"})
	    || containsRelationalComparison(text);
	facts.memoryOrLifetime = containsAny(text, rawText, {"memcpy", "memmove", "strcpy",
	    "strncpy", "strlcpy", "strcat", "strncat", "sprintf", "snprintf",
	    "malloc", "calloc", "realloc", "free", "release", "retain", "dealloc",
	    "use_after", "buffer", "copyin", "copyout", "copy_from_user", "copy_to_user",
	    "rtlcopymemory", "exallocatepool", "exfreepool", "kmalloc", "kfree"});
	facts.authorization = containsAny(text, rawText, {"entitlement", "authoriz", "authenticat",
	    "permission", "privilege", "audit_token", "credential", "sandbox",
	    "code_sign", "signature", "keychain", "access_control"});
	facts.trustBoundary = containsAny(text, rawText, {"xpc", "mach_msg", "mig_", "socket",
	    "recv", "deserialize", "unmarshal", "decode", "parse", "request",
	    "message", "client", "ipc"});
	facts.numericRisk = containsAny(text, rawText, {"length", " len", "len_", "(len", "[len", "size", "count", "offset",
	    "index", "bounds", "range", "overflow", "underflow", "integer"});
	facts.securityContext = containsAny(text, rawText, {"security", "secure", "crypto", "cipher",
	    "encrypt", "decrypt", "certificate", "rsa", "keypair", "keychain",
	    "password", "token", "identity"});
	facts.authentication = containsAny(text, rawText, {"auth", "password", "credential", "login",
	    "advertis", "security type", "vnc", "srp", "rsa"});
	facts.protocolState = containsAny(text, rawText, {"state", "status", "step", "continu",
	    "transition", "phase", "dispatch", "handle", "mechanism", "advertis",
	    "selected type", "security type"});
	facts.errorSemantics = containsAny(text, rawText, {"error", "success", "fail", "reject",
	    "invalid", "denied", "not advertised", "return code", "result"});
	facts.identityAuthority = containsAny(text, rawText, {"uid", "gid", "root", "user",
	    "identity", "credential", "privilege", "authority", "sandbox", "entitlement"});
	facts.capability = containsAny(text, rawText, {"file", "read", "write", "create", "execute",
	    "command", "launch", "helper", "copy"});
	facts.maintenanceContext = containsAny(text, rawText, {"os_log", "logging", "telemetry",
	    "diagnostic", "debug", "trace", "metric", "formatting"});
	return facts;
}

}  // namespace

const char* securityRelevanceStateName(SecurityRelevanceState state)
{
	switch (state)
	{
	case SecurityRelevanceState::Unknown: return "Unknown";
	case SecurityRelevanceState::Possible: return "Possible";
	case SecurityRelevanceState::Strong: return "Strong";
	case SecurityRelevanceState::Conflicting: return "Conflicting";
	}
	return "Unknown";
}

SecurityRelevanceAssessment assessSecurityRelevance(const PatchSignature& signature)
{
	SecurityEvidenceLattice delta;
	SecurityEvidenceLattice vulnerableDelta;
	SecurityEvidenceLattice context;
	context.join(factsFor(signature.vulnerable.name + " " + signature.fixed.name));

	for (const auto& line : signature.changedLines)
	{
		delta.join(factsFor(line.fixedText));
		vulnerableDelta.join(factsFor(line.vulnerableText));
	}
	for (const auto& value : signature.changedTokens)
		if (value.starts_with("fixed:"))
			delta.join(factsFor(value));
		else if (value.starts_with("vulnerable:"))
			vulnerableDelta.join(factsFor(value));
	for (const auto& value : signature.changedCallTargets)
		if (value.starts_with("added:"))
			delta.join(factsFor(value));
		else if (value.starts_with("removed:"))
			vulnerableDelta.join(factsFor(value));
	for (const auto& value : signature.changedConstants)
		if (isNonTrivialConstantChange(value))
		{
			if (value.starts_with("added:"))
				delta.numericRisk = true;
			else if (value.starts_with("removed:"))
				vulnerableDelta.numericRisk = true;
		}
	// String references supply context only, matching the Rust security
	// lattice: strings alone cannot elevate a patch to Strong.
	for (const auto& value : signature.changedStringReferences)
		if (value.starts_with("added:") || value.starts_with("removed:"))
			context.join(factsFor(value));

	SecurityRelevanceAssessment result;
	int points = 0;
	if (delta.guard)
	{
		points += 2;
		appendUnique(result.evidence, "The fixed patch region adds or changes a guard predicate");
	}
	if (delta.memoryOrLifetime)
	{
		points += 2;
		appendUnique(result.evidence,
		    "The changed region references a memory, allocation, or lifetime operation");
	}
	if (delta.authorization)
	{
		points += 3;
		appendUnique(result.evidence,
		    "The fixed patch region changes authorization or security-control logic");
	}
	if (delta.trustBoundary)
	{
		points += 2;
		appendUnique(result.evidence,
		    "The changed region handles an IPC, parsing, or client-input boundary");
	}
	if (delta.numericRisk)
	{
		points += 1;
		appendUnique(result.evidence,
		    "The fixed patch region changes a length, size, index, or range expression");
	}
	if (context.securityContext)
	{
		points += 1;
		appendUnique(result.evidence,
		    "The function name places the change in security-sensitive code; this is weak evidence");
	}
	if (delta.securityContext)
	{
		points += 2;
		appendUnique(result.evidence,
		    "The changed patch region directly references security-sensitive semantics");
	}
	if (delta.authentication && delta.protocolState)
	{
		points += 3;
		appendUnique(result.evidence,
		    "The patch binds authentication negotiation to protocol state");
	}
	if (delta.errorSemantics)
	{
		points += 1;
		appendUnique(result.evidence,
		    "The patch changes success, failure, or continuation handling");
	}
	if (delta.identityAuthority && delta.capability)
	{
		points += 3;
		appendUnique(result.evidence,
		    "The patch couples identity or authority to a privileged capability");
	}
	if (context.trustBoundary && !delta.trustBoundary)
	{
		points += 1;
		appendUnique(result.evidence,
		    "The function name places the change near an external-input boundary");
	}
	if (delta.maintenanceContext)
		appendUnique(result.counterEvidence,
		    "The changed region contains logging, diagnostics, or telemetry terms");
	const bool removedDangerousOperation = vulnerableDelta.memoryOrLifetime
	    && !delta.memoryOrLifetime;
	if (removedDangerousOperation)
	{
		points += 2;
		appendUnique(result.evidence,
		    "The fixed patch region removes a memory, copy, allocation, or lifetime operation");
	}
	if ((vulnerableDelta.authorization && !delta.authorization)
	    || (vulnerableDelta.guard && !delta.guard))
		appendUnique(result.counterEvidence,
		    "The selected fixed side removes a guard or authorization-related operation");

	const bool semanticSecurityPattern =
	    (delta.authentication && delta.protocolState
	        && (delta.guard || delta.errorSemantics))
	    || (delta.identityAuthority && delta.capability
	        && (delta.trustBoundary || delta.authorization))
	    ||
	    (delta.guard && (delta.memoryOrLifetime || delta.authorization
	        || delta.trustBoundary || delta.numericRisk))
	    || (delta.authorization && delta.trustBoundary);
	const bool possiblePattern = delta.authorization || delta.authentication
	    || delta.protocolState || delta.errorSemantics || delta.identityAuthority
	    || delta.capability || delta.trustBoundary
	    || delta.memoryOrLifetime || removedDangerousOperation
	    || (delta.guard && (delta.numericRisk || context.securityContext
	        || context.trustBoundary));
	result.score = std::clamp(points / 8.0, 0.0, 1.0);
	if (semanticSecurityPattern && points >= 4)
		result.state = SecurityRelevanceState::Strong;
	else if (possiblePattern && points >= 2)
		result.state = SecurityRelevanceState::Possible;
	if (result.state != SecurityRelevanceState::Unknown
	    && !result.counterEvidence.empty())
		result.state = SecurityRelevanceState::Conflicting;
	if (result.state == SecurityRelevanceState::Unknown)
	{
		result.score = std::min(result.score, 0.24);
		if (result.evidence.empty())
			result.evidence.push_back(
			    "No security-relevance pattern was established from the changed patch region");
	}
	return result;
}

}  // namespace bn_graph_diff

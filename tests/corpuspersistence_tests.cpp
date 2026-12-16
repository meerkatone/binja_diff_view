#include "corpuspersistence.h"

#include <QtCore/QCryptographicHash>
#include <QtCore/QFile>
#include <QtCore/QDir>
#include <QtCore/QTemporaryDir>
#include "nlohmann/json.hpp"

#include <cstdlib>
#include <cstdio>

using namespace bn_graph_diff;

#define check(condition) do { if (!(condition)) { \
	std::fprintf(stderr, "corpus persistence check failed at line %d: %s\n", \
	    __LINE__, #condition); \
	std::abort(); } } while (false)

int main()
{
	QTemporaryDir temporary;
	check(temporary.isValid());
	CorpusManifest manifest;
	manifest.binaries = {{1, "old.bndb", "identity-old", 10, 100, false},
	    {2, "new.bndb", "identity-new", 12, 120, false}};
	manifest.plan = buildCorpusPlan(CorpusMode::Reference, {1, 2}, 1);
	manifest.pairStates[{1, 2}] = CorpusPairState::Complete;
	manifest.metricFilters.minimumInstructionCount = 3;
	manifest.familySettings.minimumSimilarity = 0.7;
	manifest.patchMinimumScoreMargin = 0.2;
	manifest.patchMinimumCoverage = 0.75;
	manifest.lastRunElapsedMicroseconds = 123456;
	manifest.lastRunStartingResidentBytes = 1000;
	manifest.lastRunPeakResidentBytes = 2000;
	PatchSignature signature;
	signature.family = 7;
	signature.vulnerable = {1, 0x1000, "old", 20};
	signature.fixed = {2, 0x2000, "new", 22};
	signature.vulnerablePatchBlocks = {0x1010};
	signature.fixedPatchBlocks = {0x2010};
	signature.vulnerablePatchBlockIndices = {3};
	signature.fixedPatchBlockIndices = {4};
	signature.changedLines = {{"replace", "return 0", "return 1", 0x1014, 0x2014}};
	signature.changedTokens = {"vulnerable: 0", "fixed: 1"};
	signature.changedCallTargets = {"removed: old_check", "added: new_check"};
	signature.changedConstants = {"removed: 0", "added: 1"};
	signature.changedStringReferences = {"added: fixed_message"};
	signature.securityRelevance.state = SecurityRelevanceState::Possible;
	signature.securityRelevance.score = 0.5;
	signature.securityRelevance.evidence = {"test security evidence"};
	signature.viewType = BinaryNinja::FunctionViewType(NormalFunctionGraph);
	signature.extractionSchemaVersion = CurrentExtractionSchemaVersion;
	signature.matchSchemaVersion = CurrentMatchSchemaVersion;
	manifest.patchSignature = signature;
	PatchClassification classification;
	classification.binary = 2;
	classification.occurrence = signature.fixed;
	classification.state = PatchState::FixedLike;
	manifest.patchClassifications[2] = classification;
	auto referencePath = corpusManifestPath(manifest);
	check(referencePath.has_value());
	CorpusManifest lineageManifest = manifest;
	lineageManifest.plan = buildCorpusPlan(CorpusMode::Lineage, {1, 2});
	CorpusManifest overlayManifest = lineageManifest;
	overlayManifest.plan.referenceOverlay = true;
	auto overlayPath = corpusManifestPath(overlayManifest);
	auto lineagePath = corpusManifestPath(lineageManifest);
	check(overlayPath.has_value() && lineagePath.has_value() && overlayPath != lineagePath);
	CorpusManifest dirtyManifest = manifest;
	dirtyManifest.binaries[0].dirty = true;
	check(!corpusManifestPath(dirtyManifest).has_value());

	std::string path = temporary.filePath("manifest.json").toStdString();
	std::string error;
	check(saveCorpusManifest(path, manifest, &error));
	auto restored = loadCorpusManifest(path, &error);
	check(restored.has_value());
	check(restored->binaries.size() == 2);
	check(restored->plan.edges == manifest.plan.edges);
	check(restored->pairStates.at({1, 2}) == CorpusPairState::Complete);
	check(restored->metricFilters.minimumInstructionCount == 3);
	check(restored->familySettings.minimumSimilarity == 0.7);
	check(restored->patchMinimumScoreMargin == 0.2);
	check(restored->patchMinimumCoverage == 0.75);
	check(restored->lastRunElapsedMicroseconds == 123456);
	check(restored->lastRunStartingResidentBytes == 1000);
	check(restored->lastRunPeakResidentBytes == 2000);
	check(restored->patchSignature.has_value());
	check(restored->patchSignature->family == 7);
	check(restored->patchSignature->schemaVersion == PatchSignature::CurrentSchemaVersion);
	check(restored->patchSignature->changedLines.size() == 1);
	check(restored->patchSignature->changedLines[0].fixedText == "return 1");
	check(restored->patchSignature->changedLines[0].vulnerableAddress == 0x1014);
	check(restored->patchSignature->changedLines[0].fixedAddress == 0x2014);
	check(restored->patchSignature->vulnerablePatchBlockIndices
	    == signature.vulnerablePatchBlockIndices);
	check(restored->patchSignature->fixedPatchBlockIndices
	    == signature.fixedPatchBlockIndices);
	check(restored->patchSignature->changedTokens == signature.changedTokens);
	check(restored->patchSignature->changedCallTargets == signature.changedCallTargets);
	check(restored->patchSignature->changedConstants == signature.changedConstants);
	check(restored->patchSignature->changedStringReferences
	    == signature.changedStringReferences);
	check(restored->patchSignature->securityRelevance.state
	    == SecurityRelevanceState::Possible);
	check(restored->patchSignature->securityRelevance.score == 0.5);
	check(restored->patchSignature->securityRelevance.evidence
	    == signature.securityRelevance.evidence);
	check(restored->patchClassifications.at(2).state == PatchState::FixedLike);

	CorpusManifest staleManifest = manifest;
	staleManifest.patchSignature->matchSchemaVersion = CurrentMatchSchemaVersion - 1;
	std::string stalePath = temporary.filePath("stale-manifest.json").toStdString();
	check(saveCorpusManifest(stalePath, staleManifest, &error));
	auto staleRestored = loadCorpusManifest(stalePath, &error);
	check(staleRestored.has_value());
	check(!staleRestored->patchSignature.has_value());
	check(staleRestored->patchClassifications.empty());

	staleManifest = manifest;
	staleManifest.patchSignature->schemaVersion = PatchSignature::CurrentSchemaVersion - 1;
	check(saveCorpusManifest(stalePath, staleManifest, &error));
	staleRestored = loadCorpusManifest(stalePath, &error);
	check(staleRestored.has_value());
	check(!staleRestored->patchSignature.has_value());
	check(staleRestored->patchClassifications.empty());

	std::string jsonPath = temporary.filePath("export.json").toStdString();
	std::string csvPath = temporary.filePath("export.csv").toStdString();
	auto pair = std::make_shared<CorpusPairResult>();
	pair->edge = {1, 2};
	pair->state = CorpusPairState::Complete;
	pair->rawMetrics.sourceCoverage = 0.75;
	pair->metrics.sourceCoverage = 0.5;
	pair->rawMetrics.sourceOnlyFunctionCount = 17;
	pair->metrics.sourceOnlyFunctionCount = 5;
	pair->rawMetrics.targetOnlyFunctionCount = 11;
	pair->metrics.targetOnlyFunctionCount = 3;
	pair->rawMetrics.sourceOnlyInstructionCount = 75;
	pair->metrics.sourceOnlyInstructionCount = 41;
	pair->rawMetrics.targetOnlyInstructionCount = 23;
	pair->metrics.targetOnlyInstructionCount = 7;
	pair->rawMetrics.matchesByMethod["Exact"] = 3;
	pair->metrics.matchesByMethod["Exact"] = 2;
	FunctionFamily family;
	family.id = 7;
	family.state = FunctionFamilyState::Changed;
	family.members[1] = signature.vulnerable;
	family.members[2] = signature.fixed;
	family.acceptedLinks.push_back({signature.vulnerable, signature.fixed,
	    0.8, 0.9, "Structural", {1, 2}, "Changed"});
	family.members[3] = {3, 0x3000, "target", 18};
	check(requiredPatchComparisonEdges(signature, family)
	    == std::vector<CorpusEdgeKey>({{1, 3}, {2, 3}}));
	std::map<CorpusEdgeKey, CorpusPairResultRef> pairs {{{1, 2}, pair}};
	check(exportCorpusJson(jsonPath, manifest, pairs, {family}, &error));
	check(exportCorpusCsv(csvPath, manifest, pairs, {family}, &error));
	check(QFile(QString::fromStdString(jsonPath)).size() > 0);
	check(QFile(QString::fromStdString(csvPath)).size() > 0);
	QFile csv(QString::fromStdString(csvPath));
	check(csv.open(QIODevice::ReadOnly));
	QByteArray csvContents = csv.readAll();
	check(csvContents.contains("persistent_identity"));
	check(csvContents.contains("identity-old"));
	check(csvContents.contains("patch_signature"));
	check(csvContents.contains("fixed_message"));
	check(csvContents.contains("source_coverage"));
	check(csvContents.contains(R"("source_only_function_count","17","5")"));
	check(csvContents.contains(R"("target_only_function_count","11","3")"));
	QFile exportedJson(QString::fromStdString(jsonPath));
	check(exportedJson.open(QIODevice::ReadOnly));
	const auto jsonContents = exportedJson.readAll();
	auto parsed = nlohmann::json::parse(jsonContents.toStdString());
	check(parsed.at("families").size() == 1);
	check(parsed.at("families")[0].at("members").size() == 3);
	check(parsed.at("families")[0].at("accepted_links").size() == 1);
	check(parsed.at("pair_results")[0].at("raw_metrics").at("source_coverage") == 0.75);
	const auto& raw = parsed.at("pair_results")[0].at("raw_metrics");
	const auto& filtered = parsed.at("pair_results")[0].at("filtered_metrics");
	check(raw.at("source_only_function_count") == 17 && filtered.at("source_only_function_count") == 5);
	check(raw.at("target_only_function_count") == 11 && filtered.at("target_only_function_count") == 3);
	check(raw.at("source_only_instruction_count") == 75 && filtered.at("source_only_instruction_count") == 41);
	check(raw.at("target_only_instruction_count") == 23 && filtered.at("target_only_instruction_count") == 7);
	exportedJson.close();
	csv.close();
	// Fail after buffered output has begun; the prior destination must survive
	// and QSaveFile must remove its unpublished temporary file.
	const auto filesBefore = QDir(temporary.path()).entryList(QDir::Files | QDir::Hidden);
	FunctionFamily large = family;
	large.members[1].name = std::string(200000, 'x');
	for (bool asJson : {false, true})
	{
		int polls = 0;
		auto cancelDuringWrite = [&]() { return ++polls >= 4; };
		check(!(asJson
		    ? exportCorpusJson(jsonPath, manifest, pairs, {large}, &error, cancelDuringWrite)
		    : exportCorpusCsv(csvPath, manifest, pairs, {large}, &error, cancelDuringWrite)));
		check(polls >= 4 && !error.empty());
		QFile unchanged(QString::fromStdString(asJson ? jsonPath : csvPath));
		check(unchanged.open(QIODevice::ReadOnly));
		check(unchanged.readAll() == (asJson ? jsonContents : csvContents));
		check(QDir(temporary.path()).entryList(QDir::Files | QDir::Hidden) == filesBefore);
	}
	check(!exportCorpusJson(temporary.path().toStdString(), manifest, pairs, {family}, &error));
	check(QDir(temporary.path()).entryList(QDir::Files | QDir::Hidden) == filesBefore);
	// CSV quoting alone does not stop spreadsheet formula evaluation.
	for (const std::string& prefix : {"=", "+", "-", "@", "\t", "\r", "\n", "  ="})
	{
		CorpusManifest formulaManifest = manifest;
		formulaManifest.binaries[0].displayName = prefix + "1+1";
		std::string formulaPath = temporary.filePath("formula.csv").toStdString();
		check(exportCorpusCsv(formulaPath, formulaManifest, pairs, {family}, &error));
		QFile formulaFile(QString::fromStdString(formulaPath));
		check(formulaFile.open(QIODevice::ReadOnly));
		check(formulaFile.readAll().contains(QByteArray::fromStdString("\"'" + prefix + "1+1\"")));
	}

	// Names and changed-line text come from the analysed binaries and may hold
	// bytes that are not UTF-8. Saving runs in GUI-thread slots, so it must not
	// throw; the manifest and both exports substitute U+FFFD and stay loadable.
	{
		const std::string malformed = "caf\xe9_handler";
		const std::string replaced = "caf\xef\xbf\xbd_handler";
		CorpusManifest malformedManifest = manifest;
		malformedManifest.patchSignature->vulnerable.name = malformed;
		malformedManifest.patchSignature->changedLines[0].vulnerableText = malformed;
		malformedManifest.patchSignature->changedCallTargets.push_back("removed: " + malformed);
		std::string malformedPath = temporary.filePath("malformed-manifest.json").toStdString();
		bool saved = false;
		try
		{
			saved = saveCorpusManifest(malformedPath, malformedManifest, &error);
		}
		catch (...)
		{
			check(!"saveCorpusManifest threw on a malformed name");
		}
		check(saved);
		auto malformedRestored = loadCorpusManifest(malformedPath, &error);
		check(malformedRestored.has_value());
		check(malformedRestored->patchSignature.has_value());
		check(malformedRestored->patchSignature->vulnerable.name == replaced);
		check(malformedRestored->patchSignature->changedLines[0].vulnerableText == replaced);

		FunctionFamily malformedFamily = family;
		malformedFamily.members[1].name = malformed;
		malformedFamily.acceptedLinks[0].source.name = malformed;
		std::string malformedJson = temporary.filePath("malformed.json").toStdString();
		std::string malformedCsv = temporary.filePath("malformed.csv").toStdString();
		check(exportCorpusJson(malformedJson, malformedManifest, pairs, {malformedFamily}, &error));
		check(exportCorpusCsv(malformedCsv, malformedManifest, pairs, {malformedFamily}, &error));
		QFile malformedCsvFile(QString::fromStdString(malformedCsv));
		check(malformedCsvFile.open(QIODevice::ReadOnly));
		auto csvText = malformedCsvFile.readAll();
		check(csvText.isValidUtf8());
		check(csvText.contains(QByteArray::fromStdString("\"" + replaced + "\"")));
		QFile malformedExport(QString::fromStdString(malformedJson));
		check(malformedExport.open(QIODevice::ReadOnly));
		auto malformedParsed = nlohmann::json::parse(
		    malformedExport.readAll().toStdString(), nullptr, false);
		check(malformedParsed.is_object());
		check(malformedParsed.at("families")[0].at("members")[0].at("name") == replaced);
		check(malformedParsed.at("patch_signature").at("vulnerable").at("name") == replaced);
	}

	PatchSignature guardedCopy;
	guardedCopy.vulnerable = {1, 0x4000, "parse_request", 10};
	guardedCopy.fixed = {2, 0x5000, "parse_request", 12};
	guardedCopy.changedLines = {{"insert", "", "if (length <= buffer_size)",
	    std::nullopt, std::nullopt}};
	guardedCopy.changedCallTargets = {"added: memcpy_s"};
	auto strong = assessSecurityRelevance(guardedCopy);
	check(strong.state == SecurityRelevanceState::Strong);
	check(strong.score >= 0.5);

	PatchSignature advertisedAuth;
	advertisedAuth.vulnerable = {1, 0x4100, "HandleAuthTypeMessage", 10};
	advertisedAuth.fixed = {2, 0x5100, "HandleAuthTypeMessage", 14};
	advertisedAuth.changedLines = {{"insert", "",
	    "if (!advertised_auth_types.contains(selected_type)) reject_client();",
	    std::nullopt, std::nullopt}};
	advertisedAuth.changedStringReferences = {
	    "added: viewer selected auth type which was not advertised"};
	auto authenticationState = assessSecurityRelevance(advertisedAuth);
	check(authenticationState.state == SecurityRelevanceState::Strong);
	check(authenticationState.score >= 0.5);

	PatchSignature removedUnsafeCopy;
	removedUnsafeCopy.vulnerable = {1, 0x4200, "copy_request", 10};
	removedUnsafeCopy.fixed = {2, 0x5200, "copy_request", 8};
	removedUnsafeCopy.changedCallTargets = {"removed: memcpy"};
	auto removedCopyState = assessSecurityRelevance(removedUnsafeCopy);
	check(removedCopyState.state == SecurityRelevanceState::Possible);
	check(removedCopyState.score >= 0.25);

	PatchSignature nameOnly;
	nameOnly.vulnerable = {1, 0x6000, "RSAKeyPair", 10};
	nameOnly.fixed = {2, 0x7000, "RSAKeyPair", 10};
	auto unknown = assessSecurityRelevance(nameOnly);
	check(unknown.state == SecurityRelevanceState::Unknown);

	// Pointer dereference `->`, bit shifts `<<`/`>>`, and substring overlaps
	// (`pthread`, `copyright`, `profile`) must not trigger guard or capability.
	PatchSignature pointerAndShiftOnly;
	pointerAndShiftOnly.vulnerable = {1, 0x6100, "worker", 10};
	pointerAndShiftOnly.fixed = {2, 0x7100, "worker", 12};
	pointerAndShiftOnly.changedLines = {{"insert", "",
	    "ctx->flags = (ctx->flags << 2) | (val >> 1); pthread_mutex_lock(&m); load_profile();",
	    std::nullopt, std::nullopt}};
	auto nonSecurity = assessSecurityRelevance(pointerAndShiftOnly);
	check(nonSecurity.state == SecurityRelevanceState::Unknown);

	// String-only changes supply context and must not elevate a patch to Strong.
	PatchSignature stringOnly;
	stringOnly.vulnerable = {1, 0x6200, "worker", 10};
	stringOnly.fixed = {2, 0x7200, "worker", 10};
	stringOnly.changedStringReferences = {
	    "added: remote user requested root file write helper; authentication state error"};
	auto stringOnlyState = assessSecurityRelevance(stringOnly);
	check(stringOnlyState.state != SecurityRelevanceState::Strong);

	// Standalone bounds check (`guard && numericRisk`) must reach Strong.
	PatchSignature boundsCheckOnly;
	boundsCheckOnly.vulnerable = {1, 0x6300, "worker", 10};
	boundsCheckOnly.fixed = {2, 0x7300, "worker", 12};
	boundsCheckOnly.changedLines = {{"insert", "", "if (len > 0x40) return -1;",
	    std::nullopt, std::nullopt}};
	auto boundsCheckState = assessSecurityRelevance(boundsCheckOnly);
	check(boundsCheckState.state == SecurityRelevanceState::Strong);
	check(boundsCheckState.score >= 0.5);

	// Singleton semantic dimensions (e.g. authentication + errorSemantics)
	// must reach Possible rather than dropping to Unknown.
	PatchSignature authErrorOnly;
	authErrorOnly.vulnerable = {1, 0x6400, "worker", 10};
	authErrorOnly.fixed = {2, 0x7400, "worker", 11};
	authErrorOnly.changedLines = {{"insert", "", "HTTPAuth_denied();",
	    std::nullopt, std::nullopt}};
	auto authErrorState = assessSecurityRelevance(authErrorOnly);
	check(authErrorState.state == SecurityRelevanceState::Possible);

	// WPP trace GUID churn and ptrace must not add maintenance counter-evidence,
	// and acronym+Word CamelCase (`SSLFree`) / `already_freed` must match memory.
	PatchSignature wppAndAcronym;
	wppAndAcronym.vulnerable = {1, 0x6500, "worker", 10};
	wppAndAcronym.fixed = {2, 0x7500, "worker", 14};
	wppAndAcronym.changedLines = {{"insert", "",
	    "if (!already_freed) { SSLFree(ctx); ptrace(0); WPP_9907afff6807279fc60edbc71b8dfc63_Traceguids(); }",
	    std::nullopt, std::nullopt}};
	auto wppAndAcronymState = assessSecurityRelevance(wppAndAcronym);
	check(wppAndAcronymState.state == SecurityRelevanceState::Strong);
	check(wppAndAcronymState.counterEvidence.empty());

	// Signedness change in HLIL (`s<` -> `u<` on unnamed variables) must reach Strong
	// and record explicit signedness evidence.
	PatchSignature signednessFix;
	signednessFix.vulnerable = {1, 0x6600, "sub_1000", 10};
	signednessFix.fixed = {2, 0x7600, "sub_2000", 10};
	signednessFix.changedLines = {{"replace",
	    "if (var_10 s< 0x40)", "if (var_10 u< 0x40)",
	    std::nullopt, std::nullopt}};
	auto signednessState = assessSecurityRelevance(signednessFix);
	check(signednessState.state == SecurityRelevanceState::Strong);
	check(std::any_of(signednessState.evidence.begin(), signednessState.evidence.end(),
	    [](const std::string& e) { return e.find("signedness") != std::string::npos; }));

	// A Strong security patch that also logs stays Strong while retaining
	// logging counter-evidence.
	PatchSignature strongWithLogging = guardedCopy;
	strongWithLogging.changedCallTargets.push_back("added: os_log");
	auto strongLogState = assessSecurityRelevance(strongWithLogging);
	check(strongLogState.state == SecurityRelevanceState::Strong);
	check(!strongLogState.counterEvidence.empty());
	check(csvContents.contains("matches_by_method:Exact"));
	check(csvContents.contains("Structural"));

	QFile corrupt(QString::fromStdString(path));
	check(corrupt.open(QIODevice::Append));
	corrupt.write("corrupt");
	corrupt.close();
	check(!loadCorpusManifest(path, &error).has_value());

	// Valid envelope checksums must still reject out-of-range enums and
	// edges referencing unknown binaries.
	auto writeSignedManifest = [&temporary](const std::string& name, const nlohmann::json& payload) {
		std::string filePath = temporary.filePath(QString::fromStdString(name)).toStdString();
		std::string canonical = payload.dump();
		QCryptographicHash hasher(QCryptographicHash::Sha256);
		hasher.addData(QByteArrayView(canonical.data(), static_cast<qsizetype>(canonical.size())));
		nlohmann::json envelope = {
		    {"magic", "binja-diff-corpus-manifest-v1"},
		    {"sha256", hasher.result().toHex().toStdString()},
		    {"payload", payload}};
		QFile out(QString::fromStdString(filePath));
		check(out.open(QIODevice::WriteOnly | QIODevice::Truncate));
		out.write(QByteArray::fromStdString(envelope.dump()));
		out.close();
		return filePath;
	};
	nlohmann::json validPayload = {
	    {"schema_version", 1},
	    {"binaries", {{{"id", 1}, {"display_name", "a"}}, {{"id", 2}, {"display_name", "b"}}}},
	    {"mode", 0},
	    {"binary_order", {1, 2}},
	    {"edges", {{{"source", 1}, {"target", 2}, {"state", 0}}}}};
	check(loadCorpusManifest(writeSignedManifest("valid.json", validPayload), &error).has_value());
	nlohmann::json badMode = validPayload;
	badMode["mode"] = 99;
	check(!loadCorpusManifest(writeSignedManifest("bad_mode.json", badMode), &error).has_value());
	nlohmann::json badState = validPayload;
	badState["edges"][0]["state"] = 99;
	check(!loadCorpusManifest(writeSignedManifest("bad_state.json", badState), &error).has_value());
	nlohmann::json badEdge = validPayload;
	badEdge["edges"][0]["target"] = 999;
	check(!loadCorpusManifest(writeSignedManifest("bad_edge.json", badEdge), &error).has_value());
	return 0;
}

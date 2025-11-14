#include "ImportAnalyzer.h"
#include "SignatureDB.h"

namespace Sentinel {

	void ImportAnalyzer::analyze(const PEParser& parser, AnalysisResult& result) {
		if (!parser.isLoaded()) {
			return;
		}

		auto imports = parser.getImports();
		if (imports.empty()) {
			result.addFinding(
				FindingCategory::IMPORT,
				Severity::INFO,
				"No Imports",
				"Driver has no import table (statically linked or malformed)",
				0,
				"This could indicate manual API resolution or stripped imports"
			);
			return;
		}

		const auto& sigDB = SignatureDB::getInstance();

		for (const auto& import : imports) {
			analyzeImportEntry(import, result);
		}
	}

	void ImportAnalyzer::analyzeImportEntry(const ImportEntry& entry, AnalysisResult& result) {
		const auto& sigDB = SignatureDB::getInstance();
		const auto* sig = sigDB.getAPISignature(entry.functionName);

		if (sig) {
			// only report if severity is above INFO
			if (sig->severity > Severity::INFO) {
				result.addFinding(
					FindingCategory::IMPORT,
					sig->severity,
					"API Import: " + entry.functionName,
					sig->description,
					entry.rva,
					"DLL: " + entry.dllName,
					sig->confidence
				);
			}
		}
	}

} // namespace Sentinel

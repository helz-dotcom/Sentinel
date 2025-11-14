#include "AnalysisEngine.h"
#include "ImportAnalyzer.h"
#include "ExportAnalyzer.h"
#include "SectionAnalyzer.h"
#include "StringAnalyzer.h"
#include "CertValidator.h"
#include "IOCTLAnalyzer.h"
#include "DriverEntryAnalyzer.h"

namespace Sentinel {

	AnalysisResult AnalysisEngine::analyze(const std::string& filePath, bool ignoreSignature) {
		AnalysisResult result;
		result.filePath = filePath;

		// load PE
		PEParser parser;
		if (!parser.load(filePath)) {
			result.success = false;
			result.errorMessage = parser.getLastError();
			return result;
		}

		// run all analyzers
		runAllAnalyzers(parser, filePath, result, ignoreSignature);

		// finalize
		result.success = true;
		result.calculateRisk();

		return result;
	}

	void AnalysisEngine::runAllAnalyzers(const PEParser& parser, const std::string& filePath, AnalysisResult& result, bool ignoreSignature) {
		// Phase 1: Certificate validation (CRITICAL for detection - anti-cheats check signatures)
		if (!ignoreSignature) {
			CertValidator::analyze(filePath, result);
		}

		// Phase 2: PE structure analysis
		ImportAnalyzer::analyze(parser, result);
		ExportAnalyzer::analyze(parser, result);
		SectionAnalyzer::analyze(parser, result);

		// Phase 3: Content analysis (string signatures are main detection vector)
		StringAnalyzer::analyze(parser, result);
		IOCTLAnalyzer::analyze(parser, result);

		// Phase 4: DriverEntry detection (metadata for understanding, not detection)
		DriverEntryAnalyzer::analyze(parser, result);
	}

} // namespace Sentinel

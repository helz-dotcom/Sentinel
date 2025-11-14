#include "ExportAnalyzer.h"
#include <algorithm>
#include <cctype>

namespace Sentinel {

	void ExportAnalyzer::analyze(const PEParser& parser, AnalysisResult& result) {
		if (!parser.isLoaded()) {
			return;
		}

		auto exports = parser.getExports();

		if (exports.empty()) {
			// most kernel drivers have exports, so this might be suspicious
			result.addFinding(
				FindingCategory::EXPORT,
				Severity::LOW,
				"No Exports",
				"Driver has no export table (could be normal for some drivers)",
				0,
				"Some drivers don't export functions, but IOCTL-based drivers typically do"
			);
			return;
		}

		for (const auto& exp : exports) {
			// check for suspicious names
			if (isSuspiciousExportName(exp.functionName)) {
				result.addFinding(
					FindingCategory::EXPORT,
					Severity::MEDIUM,
					"Suspicious Export: " + exp.functionName,
					"Export name suggests potential read/write primitive or cheat functionality",
					exp.rva,
					"Manually review this export's implementation"
				);
			}
		}
	}

	bool ExportAnalyzer::isIOCTLHandler(const std::string& name) {
		std::string lower = name;
		std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

		return lower.find("ioctl") != std::string::npos ||
			lower.find("devicecontrol") != std::string::npos ||
			lower.find("dispatch") != std::string::npos;
	}

	bool ExportAnalyzer::isSuspiciousExportName(const std::string& name) {
		std::string lower = name;
		std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

		// common read/write primitive patterns
		std::vector<std::string> suspiciousPatterns = {
			"read",
			"write",
			"copy",
			"getbase",
			"getmodule",
			"protect",
			"alloc",
			"map",
			"attach",
			"inject",
			"bypass",
			"hide",
			"hook",
		};

		for (const auto& pattern : suspiciousPatterns) {
			if (lower.find(pattern) != std::string::npos) {
				return true;
			}
		}

		return false;
	}

} // namespace Sentinel

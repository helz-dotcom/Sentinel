#pragma once

#include "Types.h"
#include "PEParser.h"

namespace Sentinel {

	class ExportAnalyzer {
	public:
		static void analyze(const PEParser& parser, AnalysisResult& result);

	private:
		static bool isSuspiciousExportName(const std::string& name);
		static bool isIOCTLHandler(const std::string& name);
	};

} // namespace Sentinel

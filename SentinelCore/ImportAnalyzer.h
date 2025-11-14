#pragma once

#include "Types.h"
#include "PEParser.h"

namespace Sentinel {

	class ImportAnalyzer {
	public:
		static void analyze(const PEParser& parser, AnalysisResult& result);

	private:
		static void analyzeImportEntry(const ImportEntry& entry, AnalysisResult& result);
	};

} // namespace Sentinel

#pragma once

#include "Types.h"
#include "PEParser.h"

namespace Sentinel {

	class AnalysisEngine {
	public:
		static AnalysisResult analyze(const std::string& filePath, bool ignoreSignature = false);

	private:
		static void runAllAnalyzers(const PEParser& parser, const std::string& filePath, AnalysisResult& result, bool ignoreSignature);
	};

} // namespace Sentinel

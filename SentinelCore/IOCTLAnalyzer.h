#pragma once

#include "Types.h"
#include "PEParser.h"

namespace Sentinel {

	class IOCTLAnalyzer {
	public:
		static void analyze(const PEParser& parser, AnalysisResult& result);

	private:
		static void scanForIOCTLPatterns(const byte* data, size_t size, uint32_t baseOffset, AnalysisResult& result);
		static bool isIOCTLCode(uint32_t code);
		static std::string decodeIOCTL(uint32_t code);
	};

} // namespace Sentinel

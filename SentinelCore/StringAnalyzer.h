#pragma once

#include "Types.h"
#include "PEParser.h"
#include <vector>
#include <string>

namespace Sentinel {

	class StringAnalyzer {
	public:
		static void analyze(const PEParser& parser, AnalysisResult& result);

	private:
		static std::vector<std::string> extractStrings(const byte* data, size_t size, size_t minLength = 4);
		static bool isReadableAscii(byte c);
		static std::vector<std::string> extractUnicodeStrings(const byte* data, size_t size, size_t minLength = 4);
	};

} // namespace Sentinel

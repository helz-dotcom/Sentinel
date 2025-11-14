#pragma once

#include "Types.h"
#include "PEParser.h"
#include <vector>
#include <string>

namespace Sentinel {

	struct BytePattern {
		std::vector<byte> pattern;
		std::vector<bool> mask; // true = must match, false = wildcard
		std::string name;
		Severity severity;
		std::string description;
	};

	class PatternMatcher {
	public:
		static void analyze(const PEParser& parser, AnalysisResult& result);

	private:
		static void initializePatterns(std::vector<BytePattern>& patterns);
		static bool matchPattern(const byte* data, size_t size, size_t offset, const BytePattern& pattern);
		static void scanForPattern(const byte* data, size_t size, const BytePattern& pattern, AnalysisResult& result, uint32_t baseOffset = 0);
		static void scanForPatternsWithContext(const PEParser& parser, const byte* data, size_t size, const std::vector<BytePattern>& patterns, AnalysisResult& result, uint32_t baseOffset, const SectionInfo& section);
		static float calculateConfidence(const byte* data, size_t size, size_t offset, const BytePattern& pattern);
		static std::string toHexString(uint32_t value);
	};

} // namespace Sentinel

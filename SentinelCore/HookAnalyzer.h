#pragma once

#include "Types.h"
#include "PEParser.h"
#include <vector>

namespace Sentinel {

	struct HookInfo {
		std::string type;
		std::string details;
		float confidence;
	};

	class HookAnalyzer {
	public:
		static void analyze(const PEParser& parser, AnalysisResult& result);

	private:
		// inline hook detection
		static void detectInlineHooks(const PEParser& parser, AnalysisResult& result);
		static bool isInlineHookPattern(const byte* code, size_t offset, size_t codeSize);
		static bool isInlineHookAtPrologue(const byte* code, size_t offset, size_t codeSize, const SectionInfo& section, HookInfo& hookInfo);
		static bool isRelativeJump(const byte* code, size_t offset);
		static bool isAbsoluteJump(const byte* code, size_t offset);
		static bool isTrampolinePattern(const byte* code, size_t offset);

		// function boundary detection
		static std::vector<size_t> findFunctionStarts(const byte* code, size_t codeSize);
		static bool hasStandardPrologue(const byte* code, size_t remainingSize);

		// IAT hook detection
		static void detectIATHooks(const PEParser& parser, AnalysisResult& result);
		static bool isIATEntryUnusual(const PEParser& parser, uint32_t rva);

		// callback registration detection
		static void detectCallbackRegistrations(const PEParser& parser, AnalysisResult& result);
		static bool hasCallbackRegistration(const byte* code, size_t codeSize);

		// SSDT hook detection (legacy but still relevant)
		static void detectSSDTHookPatterns(const PEParser& parser, AnalysisResult& result);
		static bool hasSSDTHookPattern(const byte* code, size_t codeSize);

		// utility functions
		static std::string toHexString(uint32_t value);
	};

} // namespace Sentinel

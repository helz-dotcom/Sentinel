#pragma once

#include "Types.h"
#include "PEParser.h"

namespace Sentinel {

	class DriverEntryAnalyzer {
	public:
		static void analyze(const PEParser& parser, AnalysisResult& result);

	private:
		static bool hasEntryPoint(const PEParser& parser);
		static uint32_t getEntryPointRva(const PEParser& parser);
		static void analyzeEntryPoint(const PEParser& parser, uint32_t entryRva, AnalysisResult& result);
		static bool hasDriverEntryCharacteristics(const byte* code, size_t codeSize);
		static bool hasIoCreateDeviceCall(const byte* code, size_t codeSize);
		static bool hasIoCreateSymbolicLinkCall(const byte* code, size_t codeSize);
		static bool hasMajorFunctionSetup(const byte* code, size_t codeSize);
		static bool hasValidPrologue(const byte* code, size_t codeSize);
		static std::string toHexString(uint32_t value);
	};

} // namespace Sentinel

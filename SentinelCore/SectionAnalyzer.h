#pragma once

#include "Types.h"
#include "PEParser.h"

namespace Sentinel {

	class SectionAnalyzer {
	public:
		static void analyze(const PEParser& parser, AnalysisResult& result);

	private:
		static double calculateEntropy(const byte* data, size_t size);
		static void analyzeSectionCharacteristics(const IMAGE_SECTION_HEADER* section, AnalysisResult& result);
		static std::string getSectionName(const IMAGE_SECTION_HEADER* section);
	};

} // namespace Sentinel

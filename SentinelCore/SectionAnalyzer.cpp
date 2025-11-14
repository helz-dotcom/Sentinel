#include "SectionAnalyzer.h"
#include "SignatureDB.h"
#include <cmath>
#include <array>
#include <sstream>
#include <iomanip>

namespace Sentinel {

	// entropy analysis thresholds
	constexpr double HIGH_ENTROPY_THRESHOLD = 7.0;      // strong indicator of packing/encryption
	constexpr double ELEVATED_ENTROPY_THRESHOLD = 6.5;  // possible compression or obfuscation

	// confidence scores for entropy-based findings
	constexpr float HIGH_ENTROPY_CONFIDENCE = 0.6f;      // medium-high confidence for high entropy
	constexpr float ELEVATED_ENTROPY_CONFIDENCE = 0.3f;  // low-medium confidence for elevated entropy
	constexpr float RWX_SECTION_CONFIDENCE = 0.7f;       // high confidence for RWX sections
	constexpr float EXEC_NONCODE_CONFIDENCE = 0.4f;      // low-medium confidence for executable non-code

	void SectionAnalyzer::analyze(const PEParser& parser, AnalysisResult& result) {
		if (!parser.isLoaded()) {
			return;
		}

		uint16_t sectionCount = parser.getSectionCount();
		const auto& sigDB = SignatureDB::getInstance();

		for (uint16_t i = 0; i < sectionCount; i++) {
			auto section = parser.getSection(i);
			if (!section) continue;

			std::string sectionName = getSectionName(section);

			// calculate entropy
			uint32_t offset = parser.rvaToFileOffset(section->VirtualAddress);
			if (offset > 0 && offset < parser.getSize()) {
				const byte* sectionData = parser.getData() + offset;
				size_t dataSize = std::min<size_t>(section->SizeOfRawData, parser.getSize() - offset);

				double entropy = calculateEntropy(sectionData, dataSize);

				// high entropy indicates packing/encryption
				if (entropy > HIGH_ENTROPY_THRESHOLD) {
					result.addFinding(
						FindingCategory::ENTROPY,
						Severity::MEDIUM,
						"High Entropy Section: " + sectionName,
						"Section entropy: " + std::to_string(entropy) + " (indicates packing/encryption)",
						offset,
						"Entropy > " + std::to_string(HIGH_ENTROPY_THRESHOLD) + " suggests packed, encrypted, or compressed data",
						HIGH_ENTROPY_CONFIDENCE
					);
				}
				else if (entropy > ELEVATED_ENTROPY_THRESHOLD) {
					result.addFinding(
						FindingCategory::ENTROPY,
						Severity::LOW,
						"Elevated Entropy: " + sectionName,
						"Section entropy: " + std::to_string(entropy) + " (possibly compressed data)",
						offset,
						"Entropy between " + std::to_string(ELEVATED_ENTROPY_THRESHOLD) + "-" + std::to_string(HIGH_ENTROPY_THRESHOLD) + " could be normal for some compressed sections",
						ELEVATED_ENTROPY_CONFIDENCE
					);
				}
			}

			// check for suspicious section names
			const auto* sectionSig = sigDB.getSectionSignature(sectionName);
			if (sectionSig) {
				result.addFinding(
					FindingCategory::SECTION,
					Severity::MEDIUM,
					"Suspicious Section Name: " + sectionName,
					sectionSig->description,
					section->PointerToRawData,
					"This section name is commonly associated with code protection tools",
					sectionSig->confidence
				);
			}

			// analyze characteristics
			analyzeSectionCharacteristics(section, result);
		}
	}

	double SectionAnalyzer::calculateEntropy(const byte* data, size_t size) {
		if (!data || size == 0) return 0.0;

		// count byte frequencies
		std::array<size_t, 256> frequencies{};
		for (size_t i = 0; i < size; i++) {
			frequencies[data[i]]++;
		}

		// calculate Shannon entropy
		double entropy = 0.0;
		for (size_t freq : frequencies) {
			if (freq > 0) {
				double probability = static_cast<double>(freq) / size;
				entropy -= probability * std::log2(probability);
			}
		}

		return entropy;
	}

	void SectionAnalyzer::analyzeSectionCharacteristics(const IMAGE_SECTION_HEADER* section, AnalysisResult& result) {
		std::string sectionName = getSectionName(section);

		// check for writable+executable (RWX) sections - very suspicious
		if ((section->Characteristics & IMAGE_SCN_MEM_WRITE) && (section->Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
			result.addFinding(
				FindingCategory::SECTION,
				Severity::HIGH,
				"Writable+Executable Section: " + sectionName,
				"Section is both writable and executable (RWX) - used by some packers",
				section->PointerToRawData,
				"RWX sections allow runtime code modification",
				RWX_SECTION_CONFIDENCE
			);
		}

		// executable without code characteristic
		if ((section->Characteristics & IMAGE_SCN_MEM_EXECUTE) && !(section->Characteristics & IMAGE_SCN_CNT_CODE)) {
			result.addFinding(
				FindingCategory::SECTION,
				Severity::LOW,
				"Executable Non-Code Section: " + sectionName,
				"Section marked executable but not marked as code",
				section->PointerToRawData,
				"Could indicate obfuscation or unusual section usage",
				EXEC_NONCODE_CONFIDENCE
			);
		}
	}

	std::string SectionAnalyzer::getSectionName(const IMAGE_SECTION_HEADER* section) {
		return std::string(reinterpret_cast<const char*>(section->Name),
			strnlen(reinterpret_cast<const char*>(section->Name), IMAGE_SIZEOF_SHORT_NAME));
	}

} // namespace Sentinel

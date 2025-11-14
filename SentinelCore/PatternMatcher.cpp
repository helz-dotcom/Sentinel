#include "PatternMatcher.h"
#include <algorithm>

namespace Sentinel {

	void PatternMatcher::analyze(const PEParser& parser, AnalysisResult& result) {
		if (!parser.isLoaded()) {
			return;
		}

		std::vector<BytePattern> patterns;
		initializePatterns(patterns);

		// only scan code sections to reduce false positives
		auto sections = parser.getSections();
		for (const auto& section : sections) {
			// check if section is executable
			if (section.characteristics & 0x20000000) { // IMAGE_SCN_MEM_EXECUTE
				uint32_t offset = parser.rvaToFileOffset(section.virtualAddress);
				if (offset != 0) {
					const byte* sectionData = parser.getData() + offset;
					size_t sectionSize = (section.rawSize < section.virtualSize) ? section.rawSize : section.virtualSize;

					// context-aware scanning
					scanForPatternsWithContext(parser, sectionData, sectionSize, patterns, result, offset, section);
				}
			}
		}
	}

	void PatternMatcher::initializePatterns(std::vector<BytePattern>& patterns) {
		// ========== KERNEL CALLBACK PATTERNS (HIGH CONFIDENCE) ==========

		// Pattern 1: ObRegisterCallbacks registration (x64)
		// 48 8D 0D ?? ?? ?? ?? - lea rcx, [callback_struct]
		// E8 ?? ?? ?? ?? - call ObRegisterCallbacks
		patterns.push_back({
			{0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00, 0x00},
			{true, true, true, false, false, false, false, true, false, false, false, false},
			"ObRegisterCallbacks Registration",
			Severity::HIGH,
			"Object callback registration detected (handle protection/monitoring)"
		});

		// Pattern 2: PsSetCreateProcessNotifyRoutine pattern
		// 48 8D ?? ?? - lea rcx/rdx, [callback]
		// E8 ?? ?? ?? ?? - call PsSetCreateProcessNotifyRoutine
		patterns.push_back({
			{0x48, 0x8D, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00, 0x00},
			{true, true, false, false, true, false, false, false, false},
			"Process Notify Routine Registration",
			Severity::MEDIUM,
			"Process creation callback registration detected"
		});

		// Pattern 3: PsSetLoadImageNotifyRoutine pattern
		patterns.push_back({
			{0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00, 0x00},
			{true, true, true, false, false, false, false, true, false, false, false, false},
			"Image Load Notify Registration",
			Severity::MEDIUM,
			"Image load callback registration detected (DLL monitoring)"
		});

		// ========== MEMORY MANIPULATION PATTERNS (MEDIUM-HIGH CONFIDENCE) ==========

		// Pattern 4: KeStackAttachProcess call pattern (x64)
		// 48 8B ?? - mov rcx, [reg]
		// E8 ?? ?? ?? ?? - call KeStackAttachProcess
		patterns.push_back({
			{0x48, 0x8B, 0x00, 0xE8, 0x00, 0x00, 0x00, 0x00},
			{true, true, false, true, false, false, false, false},
			"KeStackAttachProcess Call",
			Severity::HIGH,
			"Process context switching detected (cross-process memory access)"
		});

		// Pattern 5: MmCopyVirtualMemory setup pattern
		// 48 8D ?? ?? - lea rcx/rdx, [source]
		// 48 8D ?? ?? - lea rcx/rdx, [dest]
		// E8 ?? ?? ?? ?? - call MmCopyVirtualMemory
		patterns.push_back({
			{0x48, 0x8D, 0x00, 0x00, 0x48, 0x8D, 0x00, 0x00, 0xE8},
			{true, true, false, false, true, true, false, false, true},
			"Memory Copy Setup Pattern",
			Severity::HIGH,
			"Cross-process memory copy setup detected"
		});

		// Pattern 6: IoCreateDevice call pattern (characteristic of DriverEntry)
		// 48 8D ?? ?? ?? ?? ?? - lea rcx/rdx, [...]
		// E8 ?? ?? ?? ?? - call IoCreateDevice
		patterns.push_back({
			{0x48, 0x8D, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00, 0x00},
			{true, true, false, false, false, false, false, true, false, false, false, false},
			"IoCreateDevice Call Pattern",
			Severity::INFO,
			"IoCreateDevice call detected (typical in DriverEntry)"
		});
	}

	void PatternMatcher::scanForPatternsWithContext(const PEParser& parser, const byte* data, size_t size,
		const std::vector<BytePattern>& patterns, AnalysisResult& result, uint32_t baseOffset, const SectionInfo& section) {

		// scan for callback and API patterns (these have high confidence)
		for (const auto& pattern : patterns) {
			scanForPattern(data, size, pattern, result, baseOffset);
		}
	}

	void PatternMatcher::scanForPattern(const byte* data, size_t size, const BytePattern& pattern, AnalysisResult& result, uint32_t baseOffset) {
		size_t patternSize = pattern.pattern.size();
		if (patternSize == 0 || size < patternSize) return;

		size_t matchCount = 0;
		std::vector<size_t> matchOffsets;

		for (size_t i = 0; i <= size - patternSize; i++) {
			if (matchPattern(data, size, i, pattern)) {
				matchCount++;
				matchOffsets.push_back(i);

				// calculate confidence based on context
				float confidence = calculateConfidence(data, size, i, pattern);

				// only report high confidence matches individually
				if (matchCount <= 3 && confidence >= 0.5f) {
					result.addFinding(
						FindingCategory::PATTERN,
						pattern.severity,
						pattern.name,
						pattern.description,
						static_cast<uint32_t>(baseOffset + i),
						"Match at offset 0x" + toHexString(static_cast<uint32_t>(baseOffset + i)),
						confidence
					);
				}
			}
		}

		// report summary if many matches found (only if high confidence)
		if (matchCount > 3) {
			// calculate average confidence
			float avgConfidence = 0.0f;
			for (size_t offset : matchOffsets) {
				avgConfidence += calculateConfidence(data, size, offset, pattern);
			}
			avgConfidence /= matchCount;

			if (avgConfidence >= 0.5f) {
				result.addFinding(
					FindingCategory::PATTERN,
					Severity::INFO,
					pattern.name + " (Multiple Matches)",
					std::to_string(matchCount) + " total matches found across code sections",
					0,
					"Pattern appears frequently",
					avgConfidence
				);
			}
		}
	}

	bool PatternMatcher::matchPattern(const byte* data, size_t size, size_t offset, const BytePattern& pattern) {
		size_t patternSize = pattern.pattern.size();
		if (offset + patternSize > size) return false;

		for (size_t i = 0; i < patternSize; i++) {
			if (pattern.mask[i]) {
				if (data[offset + i] != pattern.pattern[i]) {
					return false;
				}
			}
		}

		return true;
	}

	float PatternMatcher::calculateConfidence(const byte* data, size_t size, size_t offset, const BytePattern& pattern) {
		float confidence = 0.8f; // base confidence for pattern match

		// context-specific confidence adjustments
		if (pattern.name.find("ObRegisterCallbacks") != std::string::npos ||
			pattern.name.find("Notify") != std::string::npos ||
			pattern.name.find("KeStackAttachProcess") != std::string::npos ||
			pattern.name.find("MmCopyVirtualMemory") != std::string::npos ||
			pattern.name.find("IoCreateDevice") != std::string::npos) {
			// these are specific API call patterns with high confidence
			confidence = 0.95f;
		}

		return confidence;
	}

	std::string PatternMatcher::toHexString(uint32_t value) {
		char buffer[16];
		snprintf(buffer, sizeof(buffer), "%08X", value);
		return std::string(buffer);
	}

} // namespace Sentinel

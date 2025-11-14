#pragma once

#include <string>
#include <vector>
#include <cstdint>

namespace Sentinel {

	enum class Severity {
		INFO = 0,
		LOW = 10,
		MEDIUM = 25,
		HIGH = 50,
		CRITICAL = 100
	};

	enum class RiskLevel {
		LOW,       // 0-25 (unlikely to be detected)
		MEDIUM,    // 26-75 (may be detected with deep scans)
		HIGH,      // 76-150 (likely to be detected)
		CRITICAL   // 151+ (certain detection - cheat strings present)
	};

	enum class FindingCategory {
		IMPORT,
		EXPORT,
		SECTION,
		STRING,
		CERTIFICATE,
		IOCTL,
		PATTERN,
		ENTROPY,
		METADATA
	};

	struct Finding {
		FindingCategory category;
		Severity severity;
		std::string title;
		std::string description;
		uint32_t fileOffset;
		std::string details;
		float confidence; // 0.0 to 1.0, where 1.0 = high confidence, 0.0 = likely false positive

		Finding(FindingCategory cat, Severity sev, const std::string& t, const std::string& desc, uint32_t offset = 0, const std::string& det = "", float conf = 1.0f)
			: category(cat), severity(sev), title(t), description(desc), fileOffset(offset), details(det), confidence(conf) {}

		int getScore() const {
			// scale score by confidence
			return static_cast<int>(static_cast<float>(static_cast<int>(severity)) * confidence);
		}

		const char* getConfidenceString() const {
			// confidence level thresholds for display
			constexpr float VERY_HIGH_CONFIDENCE_THRESHOLD = 0.9f;
			constexpr float HIGH_CONFIDENCE_THRESHOLD = 0.75f;
			constexpr float MEDIUM_CONFIDENCE_THRESHOLD = 0.5f;
			constexpr float LOW_CONFIDENCE_THRESHOLD = 0.25f;

			if (confidence >= VERY_HIGH_CONFIDENCE_THRESHOLD) return "Very High";
			if (confidence >= HIGH_CONFIDENCE_THRESHOLD) return "High";
			if (confidence >= MEDIUM_CONFIDENCE_THRESHOLD) return "Medium";
			if (confidence >= LOW_CONFIDENCE_THRESHOLD) return "Low";
			return "Very Low";
		}
	};

	struct AnalysisResult {
		std::string filePath;
		bool success;
		std::string errorMessage;
		std::vector<Finding> findings;
		int totalScore;
		RiskLevel riskLevel;

		AnalysisResult() : success(false), totalScore(0), riskLevel(RiskLevel::LOW) {}

		void calculateRisk() {
			totalScore = 0;
			for (const auto& finding : findings) {
				totalScore += finding.getScore();
			}

			// detection risk thresholds (based on confidence-weighted scoring)
			constexpr int LOW_RISK_THRESHOLD = 25;       // 0-25: unlikely to be detected
			constexpr int MEDIUM_RISK_THRESHOLD = 75;    // 26-75: may be detected with deep scans
			constexpr int HIGH_RISK_THRESHOLD = 150;     // 76-150: likely to be detected
			// 151+: certain detection

			if (totalScore <= LOW_RISK_THRESHOLD) {
				riskLevel = RiskLevel::LOW;
			}
			else if (totalScore <= MEDIUM_RISK_THRESHOLD) {
				riskLevel = RiskLevel::MEDIUM;
			}
			else if (totalScore <= HIGH_RISK_THRESHOLD) {
				riskLevel = RiskLevel::HIGH;
			}
			else {
				riskLevel = RiskLevel::CRITICAL;
			}
		}

		void addFinding(FindingCategory cat, Severity sev, const std::string& title, const std::string& desc, uint32_t offset = 0, const std::string& details = "", float confidence = 1.0f) {
			findings.emplace_back(cat, sev, title, desc, offset, details, confidence);
		}

		int countBySeverity(Severity sev) const {
			int count = 0;
			for (const auto& f : findings) {
				if (f.severity == sev) count++;
			}
			return count;
		}

		int countByCategory(FindingCategory cat) const {
			int count = 0;
			for (const auto& f : findings) {
				if (f.category == cat) count++;
			}
			return count;
		}
	};

	struct ImportEntry {
		std::string dllName;
		std::string functionName;
		uint32_t rva;
	};

	struct ExportEntry {
		std::string functionName;
		uint32_t rva;
		uint16_t ordinal;
	};

	struct SectionInfo {
		std::string name;
		uint32_t virtualAddress;
		uint32_t virtualSize;
		uint32_t rawSize;
		uint32_t characteristics;
		double entropy;
	};

	// common type aliases
	using byte = uint8_t;
	using word = uint16_t;
	using dword = uint32_t;
	using qword = uint64_t;

	// helper function to convert severity to string
	inline const char* severityToString(Severity severity) {
		switch (severity) {
		case Severity::CRITICAL: return "CRITICAL";
		case Severity::HIGH: return "HIGH";
		case Severity::MEDIUM: return "MEDIUM";
		case Severity::LOW: return "LOW";
		case Severity::INFO: return "INFO";
		default: return "UNKNOWN";
		}
	}

	inline const char* riskLevelToString(RiskLevel level) {
		switch (level) {
		case RiskLevel::LOW: return "LOW";
		case RiskLevel::MEDIUM: return "MEDIUM";
		case RiskLevel::HIGH: return "HIGH";
		case RiskLevel::CRITICAL: return "CRITICAL";
		default: return "UNKNOWN";
		}
	}

	inline const char* categoryToString(FindingCategory category) {
		switch (category) {
		case FindingCategory::IMPORT: return "IMPORT";
		case FindingCategory::EXPORT: return "EXPORT";
		case FindingCategory::SECTION: return "SECTION";
		case FindingCategory::STRING: return "STRING";
		case FindingCategory::CERTIFICATE: return "CERTIFICATE";
		case FindingCategory::IOCTL: return "IOCTL";
		case FindingCategory::PATTERN: return "PATTERN";
		case FindingCategory::ENTROPY: return "ENTROPY";
		case FindingCategory::METADATA: return "METADATA";
		default: return "UNKNOWN";
		}
	}

} // namespace Sentinel

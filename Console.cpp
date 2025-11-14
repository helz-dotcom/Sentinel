#include "Console.h"
#include <iostream>
#include <iomanip>
#include <algorithm>

namespace Sentinel {

	Console::ConsoleState::ConsoleState() : handle(INVALID_HANDLE_VALUE), originalAttributes(0), initialized(false) {
		handle = GetStdHandle(STD_OUTPUT_HANDLE);
		if (handle != INVALID_HANDLE_VALUE) {
			CONSOLE_SCREEN_BUFFER_INFO csbi;
			if (GetConsoleScreenBufferInfo(handle, &csbi)) {
				originalAttributes = csbi.wAttributes;
				initialized = true;
			}
		}
	}

	Console::ConsoleState::~ConsoleState() {
		// restore original console attributes on cleanup
		if (handle != INVALID_HANDLE_VALUE && initialized) {
			SetConsoleTextAttribute(handle, originalAttributes);
		}
	}

	Console::ConsoleState& Console::getState() {
		// meyer's singleton - thread-safe in c++11 and later
		static ConsoleState state;
		return state;
	}

	void Console::initialize() {
		// explicitly initialize the console state
		getState();
	}

	void Console::setColor(ConsoleColor color) {
		auto& state = getState();
		if (state.handle == INVALID_HANDLE_VALUE || !state.initialized) return;

		WORD attributes = state.originalAttributes;

		switch (color) {
		case ConsoleColor::RED:
			attributes = FOREGROUND_RED | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::GREEN:
			attributes = FOREGROUND_GREEN | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::YELLOW:
			attributes = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::BLUE:
			attributes = FOREGROUND_BLUE | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::CYAN:
			attributes = FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::MAGENTA:
			attributes = FOREGROUND_RED | FOREGROUND_BLUE | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::GRAY:
			attributes = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
			break;
		case ConsoleColor::DARK_GRAY:
			attributes = FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::BRIGHT_RED:
			attributes = FOREGROUND_RED | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::BRIGHT_GREEN:
			attributes = FOREGROUND_GREEN | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::BRIGHT_YELLOW:
			attributes = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
			break;
		case ConsoleColor::DEFAULT:
		default:
			attributes = state.originalAttributes;
			break;
		}

		SetConsoleTextAttribute(state.handle, attributes);
	}

	void Console::resetColor() {
		auto& state = getState();
		if (state.handle != INVALID_HANDLE_VALUE && state.initialized) {
			SetConsoleTextAttribute(state.handle, state.originalAttributes);
		}
	}

	void Console::print(const std::string& message, ConsoleColor color) {
		setColor(color);
		std::cout << message;
		resetColor();
	}

	void Console::println(const std::string& message, ConsoleColor color) {
		setColor(color);
		std::cout << message << std::endl;
		resetColor();
	}

	ConsoleColor Console::severityToColor(Severity severity) {
		switch (severity) {
		case Severity::CRITICAL:
			return ConsoleColor::BRIGHT_RED;
		case Severity::HIGH:
			return ConsoleColor::RED;
		case Severity::MEDIUM:
			return ConsoleColor::YELLOW;
		case Severity::LOW:
			return ConsoleColor::BLUE;
		case Severity::INFO:
		default:
			return ConsoleColor::GRAY;
		}
	}

	ConsoleColor Console::riskLevelToColor(RiskLevel risk) {
		switch (risk) {
		case RiskLevel::CRITICAL:
			return ConsoleColor::BRIGHT_RED;
		case RiskLevel::HIGH:
			return ConsoleColor::RED;
		case RiskLevel::MEDIUM:
			return ConsoleColor::YELLOW;
		case RiskLevel::LOW:
		default:
			return ConsoleColor::GREEN;
		}
	}

	ConsoleColor Console::confidenceToColor(float confidence) {
		// confidence level thresholds (match Types.h)
		constexpr float VERY_HIGH_CONFIDENCE_THRESHOLD = 0.9f;
		constexpr float HIGH_CONFIDENCE_THRESHOLD = 0.75f;
		constexpr float MEDIUM_CONFIDENCE_THRESHOLD = 0.5f;
		constexpr float LOW_CONFIDENCE_THRESHOLD = 0.25f;

		if (confidence >= VERY_HIGH_CONFIDENCE_THRESHOLD) return ConsoleColor::BRIGHT_RED;
		if (confidence >= HIGH_CONFIDENCE_THRESHOLD) return ConsoleColor::RED;
		if (confidence >= MEDIUM_CONFIDENCE_THRESHOLD) return ConsoleColor::YELLOW;
		if (confidence >= LOW_CONFIDENCE_THRESHOLD) return ConsoleColor::BLUE;
		return ConsoleColor::GRAY;
	}

	std::string Console::getDetectionRiskExplanation(RiskLevel risk) {
		switch (risk) {
		case RiskLevel::LOW:
			return "(Unlikely to be detected - no obvious signatures)";
		case RiskLevel::MEDIUM:
			return "(May be detected with deep scans or behavioral analysis)";
		case RiskLevel::HIGH:
			return "(Likely to be detected - suspicious patterns present)";
		case RiskLevel::CRITICAL:
			return "(CERTAIN DETECTION - cheat-related strings found!)";
		default:
			return "";
		}
	}

	void Console::printSeverity(Severity severity, const std::string& message) {
		print("[", ConsoleColor::GRAY);
		print(severityToString(severity), severityToColor(severity));
		print("] ", ConsoleColor::GRAY);
		println(message);
	}

	void Console::printRiskLevel(RiskLevel risk, const std::string& message) {
		print(message + ": ", ConsoleColor::DEFAULT);
		println(riskLevelToString(risk), riskLevelToColor(risk));
	}

	void Console::printHeader(const std::string& header) {
		println("");
		println("===============================================================================", ConsoleColor::CYAN);
		print("  ", ConsoleColor::CYAN);
		println(header, ConsoleColor::BRIGHT_YELLOW);
		println("===============================================================================", ConsoleColor::CYAN);
		println("");
	}

	void Console::printSubHeader(const std::string& subHeader) {
		println("");
		print(">> ", ConsoleColor::CYAN);
		println(subHeader, ConsoleColor::BRIGHT_YELLOW);
		println("-------------------------------------------------------------------------------", ConsoleColor::DARK_GRAY);
	}

	void Console::printSeparator() {
		println("-------------------------------------------------------------------------------", ConsoleColor::DARK_GRAY);
	}

	void Console::printFinding(const Finding& finding, int index) {
		// finding number and severity
		print("[", ConsoleColor::GRAY);
		print(std::to_string(index), ConsoleColor::CYAN);
		print("] ", ConsoleColor::GRAY);
		print("[", ConsoleColor::GRAY);
		print(severityToString(finding.severity), severityToColor(finding.severity));
		print("] ", ConsoleColor::GRAY);
		print("[", ConsoleColor::GRAY);
		print(categoryToString(finding.category), ConsoleColor::MAGENTA);
		println("]", ConsoleColor::GRAY);

		// title
		print("  > ", ConsoleColor::CYAN);
		println(finding.title, ConsoleColor::BRIGHT_YELLOW);

		// description
		print("    ", ConsoleColor::GRAY);
		println(finding.description, ConsoleColor::DEFAULT);

		// details if present
		if (!finding.details.empty()) {
			print("    ", ConsoleColor::GRAY);
			println("Details: " + finding.details, ConsoleColor::GRAY);
		}

		// file offset if present
		if (finding.fileOffset > 0) {
			print("    ", ConsoleColor::GRAY);
			print("Offset: 0x", ConsoleColor::GRAY);
			std::cout << std::hex << finding.fileOffset << std::dec;
			println("", ConsoleColor::GRAY);
		}

		// confidence score
		print("    ", ConsoleColor::GRAY);
		print("Confidence: ", ConsoleColor::GRAY);
		print(finding.getConfidenceString(), confidenceToColor(finding.confidence));
		print(" (", ConsoleColor::GRAY);
		std::cout << std::fixed << std::setprecision(0) << (finding.confidence * 100.0f) << "%";
		println(")", ConsoleColor::GRAY);

		println("");
	}

	void Console::printFileInfo(const AnalysisResult& result) {
		printSubHeader("File Information");
		print("  File: ", ConsoleColor::GRAY);
		println(result.filePath, ConsoleColor::CYAN);
		println("");
	}

	void Console::printRiskSummary(const AnalysisResult& result) {
		printSubHeader("Detection Risk Assessment");
		print("  Detection Risk: ", ConsoleColor::GRAY);
		println(riskLevelToString(result.riskLevel), riskLevelToColor(result.riskLevel));
		print("  ", ConsoleColor::GRAY);
		println(getDetectionRiskExplanation(result.riskLevel), ConsoleColor::GRAY);
		print("  Total Score: ", ConsoleColor::GRAY);
		println(std::to_string(result.totalScore), riskLevelToColor(result.riskLevel));
		println("");
	}

	void Console::printSeverityBreakdown(const AnalysisResult& result) {
		int critical = result.countBySeverity(Severity::CRITICAL);
		int high = result.countBySeverity(Severity::HIGH);
		int medium = result.countBySeverity(Severity::MEDIUM);
		int low = result.countBySeverity(Severity::LOW);

		printSubHeader("Summary by Severity");
		if (critical > 0) {
			print("  CRITICAL: ", ConsoleColor::BRIGHT_RED);
			println(std::to_string(critical) + " findings", ConsoleColor::BRIGHT_RED);
		}
		if (high > 0) {
			print("  HIGH:     ", ConsoleColor::RED);
			println(std::to_string(high) + " findings", ConsoleColor::RED);
		}
		if (medium > 0) {
			print("  MEDIUM:   ", ConsoleColor::YELLOW);
			println(std::to_string(medium) + " findings", ConsoleColor::YELLOW);
		}
		if (low > 0) {
			print("  LOW:      ", ConsoleColor::BLUE);
			println(std::to_string(low) + " findings", ConsoleColor::BLUE);
		}
		println("");
	}

	void Console::printCategoryBreakdown(const AnalysisResult& result) {
		printSubHeader("Summary by Category");
		int imports = result.countByCategory(FindingCategory::IMPORT);
		int exports = result.countByCategory(FindingCategory::EXPORT);
		int sections = result.countByCategory(FindingCategory::SECTION);
		int strings = result.countByCategory(FindingCategory::STRING);
		int certs = result.countByCategory(FindingCategory::CERTIFICATE);
		int ioctls = result.countByCategory(FindingCategory::IOCTL);
		int patterns = result.countByCategory(FindingCategory::PATTERN);
		int entropy = result.countByCategory(FindingCategory::ENTROPY);

		if (imports > 0) println("  Suspicious Imports:     " + std::to_string(imports), ConsoleColor::CYAN);
		if (exports > 0) println("  Suspicious Exports:     " + std::to_string(exports), ConsoleColor::CYAN);
		if (sections > 0) println("  Section Issues:         " + std::to_string(sections), ConsoleColor::CYAN);
		if (strings > 0) println("  Suspicious Strings:     " + std::to_string(strings), ConsoleColor::CYAN);
		if (certs > 0) println("  Certificate Issues:     " + std::to_string(certs), ConsoleColor::CYAN);
		if (ioctls > 0) println("  IOCTL Patterns:         " + std::to_string(ioctls), ConsoleColor::CYAN);
		if (patterns > 0) println("  Code Patterns:          " + std::to_string(patterns), ConsoleColor::CYAN);
		if (entropy > 0) println("  Entropy/Packing:        " + std::to_string(entropy), ConsoleColor::CYAN);
		println("");
	}

	void Console::printDetailedFindings(const AnalysisResult& result, bool verbose, int maxPreview) {
		if (!verbose) {
			// non-verbose: only show CRITICAL and HIGH severity findings
			auto criticalFindings = std::vector<Finding>();
			for (const auto& f : result.findings) {
				if (f.severity == Severity::CRITICAL || f.severity == Severity::HIGH) {
					criticalFindings.push_back(f);
				}
			}

			if (!criticalFindings.empty()) {
				printSubHeader("Critical & High Severity Findings");
				println("  (use --verbose to see all findings)", ConsoleColor::DARK_GRAY);
				println("");

				std::sort(criticalFindings.begin(), criticalFindings.end(),
					[](const Finding& a, const Finding& b) {
						return static_cast<int>(a.severity) > static_cast<int>(b.severity);
					});

				int index = 1;
				for (const auto& finding : criticalFindings) {
					if (index > maxPreview) {
						println("  ... and " + std::to_string(criticalFindings.size() - maxPreview) + " more (use --verbose)", ConsoleColor::DARK_GRAY);
						break;
					}
					printFinding(finding, index++);
				}
			}
			else {
				println("  No critical or high severity findings.", ConsoleColor::GREEN);
				println("");
			}
		}
		else {
			// verbose mode: show all findings
			if (!result.findings.empty()) {
				printSubHeader("All Findings (Verbose Mode)");

				auto sortedFindings = result.findings;
				std::sort(sortedFindings.begin(), sortedFindings.end(),
					[](const Finding& a, const Finding& b) {
						return static_cast<int>(a.severity) > static_cast<int>(b.severity);
					});

				int index = 1;
				for (const auto& finding : sortedFindings) {
					printFinding(finding, index++);
				}
			}
			else {
				println("  No findings detected.", ConsoleColor::GREEN);
				println("");
			}
		}
	}

	void Console::printAnalysisResult(const AnalysisResult& result, bool verbose) {
		// maximum findings to display in non-verbose mode
		constexpr int MAX_FINDINGS_PREVIEW = 10;

		if (!result.success) {
			println("");
			print("[ERROR] ", ConsoleColor::BRIGHT_RED);
			println("Analysis failed: " + result.errorMessage, ConsoleColor::RED);
			return;
		}

		printHeader("SENTINEL - Driver Detection Risk Analysis");
		printFileInfo(result);
		printRiskSummary(result);
		printSeverityBreakdown(result);
		printCategoryBreakdown(result);
		printDetailedFindings(result, verbose, MAX_FINDINGS_PREVIEW);
		printSeparator();
		println("");
	}

} // namespace Sentinel

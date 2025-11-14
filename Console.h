#pragma once

#include "SentinelCore/Types.h"
#include <string>
#include <Windows.h>

namespace Sentinel {

	enum class ConsoleColor {
		DEFAULT,
		RED,
		GREEN,
		YELLOW,
		BLUE,
		CYAN,
		MAGENTA,
		GRAY,
		DARK_GRAY,
		BRIGHT_RED,
		BRIGHT_GREEN,
		BRIGHT_YELLOW
	};

	class Console {
	public:
		// initialize console (called automatically on first use)
		static void initialize();

		// colored output
		static void print(const std::string& message, ConsoleColor color = ConsoleColor::DEFAULT);
		static void println(const std::string& message, ConsoleColor color = ConsoleColor::DEFAULT);

		// severity-based output
		static void printSeverity(Severity severity, const std::string& message);
		static void printRiskLevel(RiskLevel risk, const std::string& message);

		// formatted output
		static void printHeader(const std::string& header);
		static void printSubHeader(const std::string& subHeader);
		static void printSeparator();
		static void printFinding(const Finding& finding, int index);

		// analysis result display
		static void printAnalysisResult(const AnalysisResult& result, bool verbose = false);

	private:
		Console() = delete;
		~Console() = delete;

		struct ConsoleState {
			HANDLE handle;
			WORD originalAttributes;
			bool initialized;

			ConsoleState();
			~ConsoleState();
		};

		static ConsoleState& getState();
		static void setColor(ConsoleColor color);
		static void resetColor();
		static ConsoleColor severityToColor(Severity severity);
		static ConsoleColor riskLevelToColor(RiskLevel risk);
		static ConsoleColor confidenceToColor(float confidence);
		static std::string getDetectionRiskExplanation(RiskLevel risk);

		// helper functions for printAnalysisResult
		static void printFileInfo(const AnalysisResult& result);
		static void printRiskSummary(const AnalysisResult& result);
		static void printSeverityBreakdown(const AnalysisResult& result);
		static void printCategoryBreakdown(const AnalysisResult& result);
		static void printDetailedFindings(const AnalysisResult& result, bool verbose, int maxPreview);
	};

} // namespace Sentinel

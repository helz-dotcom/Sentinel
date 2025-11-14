#include "Console.h"
#include "CLI.h"
#include "SentinelCore/AnalysisEngine.h"
#include <iostream>
#include <filesystem>

using namespace Sentinel;

int main(int argc, char* argv[]) {
	// initialize console (happens automatically on first use, but explicit call ensures cleanup registration)
	Console::initialize();

	// parse command-line arguments
	CLIOptions options = CLI::parse(argc, argv);

	if (options.showHelp) {
		CLI::printUsage();
		return 0;
	}

	if (options.showVersion) {
		CLI::printVersion();
		return 0;
	}

	// show banner
	CLI::printBanner();

	// validate file exists
	if (!std::filesystem::exists(options.filePath)) {
		Console::println("Error: File not found: " + options.filePath, ConsoleColor::RED);
		return 1;
	}

	// run comprehensive analysis
	Console::print("Analyzing: ", ConsoleColor::GRAY);
	Console::println(options.filePath, ConsoleColor::CYAN);
	if (options.ignoreSignature) {
		Console::println("  (skipping certificate validation)", ConsoleColor::DARK_GRAY);
	}
	Console::println("");
	Console::println("Running comprehensive analysis...", ConsoleColor::YELLOW);
	Console::println("");

	AnalysisResult result = AnalysisEngine::analyze(options.filePath, options.ignoreSignature);

	// display results
	Console::printAnalysisResult(result, options.verbose);

	// return code based on risk level
	if (result.riskLevel == RiskLevel::CRITICAL) {
		return 3;
	}
	else if (result.riskLevel == RiskLevel::HIGH) {
		return 2;
	}
	else if (result.riskLevel == RiskLevel::MEDIUM) {
		return 1;
	}

	return 0;
}

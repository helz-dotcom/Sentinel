#include "CLI.h"
#include "Console.h"
#include <iostream>
#include <filesystem>
#include <algorithm>

namespace Sentinel {

	// maximum path length (Windows MAX_PATH is 260, but we're more conservative)
	constexpr size_t MAX_PATH_LENGTH = 4096;

	static bool validateFilePath(const std::string& path, std::string& errorMsg) {
		// check path length
		if (path.empty()) {
			errorMsg = "File path is empty";
			return false;
		}

		if (path.length() > MAX_PATH_LENGTH) {
			errorMsg = "File path too long (max 4096 characters)";
			return false;
		}

		// check for null bytes (path injection attempt)
		if (path.find('\0') != std::string::npos) {
			errorMsg = "File path contains null bytes";
			return false;
		}

		// check for common directory traversal patterns
		if (path.find("..\\") != std::string::npos || path.find("../") != std::string::npos) {
			// allow legitimate paths with .. but warn if suspicious
			size_t dotDotCount = 0;
			for (size_t i = 0; i < path.length() - 1; i++) {
				if (path[i] == '.' && path[i + 1] == '.') {
					dotDotCount++;
				}
			}
			if (dotDotCount > 3) {
				errorMsg = "Suspicious path with excessive directory traversal";
				return false;
			}
		}

		// validate file extension (should be .sys for drivers)
		std::filesystem::path fsPath(path);
		std::string ext = fsPath.extension().string();
		std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

		if (ext != ".sys" && ext != ".dll" && ext != ".exe") {
			Console::println("Warning: File extension '" + ext + "' is unusual for a driver (expected .sys)", ConsoleColor::YELLOW);
		}

		// check if path contains suspicious characters (excluding normal path separators)
		const std::string suspicious = "<>|*?\"";
		for (char c : suspicious) {
			if (path.find(c) != std::string::npos) {
				errorMsg = "File path contains invalid character: " + std::string(1, c);
				return false;
			}
		}

		return true;
	}

	CLIOptions CLI::parse(int argc, char* argv[]) {
		CLIOptions options;

		if (argc < 2) {
			options.showHelp = true;
			return options;
		}

		for (int i = 1; i < argc; i++) {
			std::string arg = argv[i];

			if (isFlag(arg)) {
				if (arg == "-h" || arg == "--help") {
					options.showHelp = true;
				}
				else if (arg == "-v" || arg == "--verbose") {
					options.verbose = true;
				}
				else if (arg == "--version") {
					options.showVersion = true;
				}
				else if (arg == "--ignore-signature") {
					options.ignoreSignature = true;
				}
				else {
					Console::println("Unknown flag: " + arg, ConsoleColor::RED);
					options.showHelp = true;
				}
			}
			else {
				// assume it's the file path
				if (options.filePath.empty()) {
					std::string errorMsg;
					if (!validateFilePath(arg, errorMsg)) {
						Console::println("Error: Invalid file path - " + errorMsg, ConsoleColor::RED);
						options.showHelp = true;
						return options;
					}
					options.filePath = arg;
				}
				else {
					Console::println("Multiple file paths specified. Using first one.", ConsoleColor::YELLOW);
				}
			}
		}

		// validate
		if (!options.showHelp && !options.showVersion && options.filePath.empty()) {
			Console::println("Error: No driver file specified", ConsoleColor::RED);
			options.showHelp = true;
		}

		return options;
	}

	void CLI::printBanner() {
		Console::println("");
		Console::println("  ====================================================================", ConsoleColor::CYAN);
		Console::println("   _____ ______ _   _ _______ _____ _   _ ______ _     ", ConsoleColor::BRIGHT_YELLOW);
		Console::println("  / ____|  ____| \\ | |__   __|_   _| \\ | |  ____| |    ", ConsoleColor::BRIGHT_YELLOW);
		Console::println(" | (___ | |__  |  \\| |  | |    | | |  \\| | |__  | |    ", ConsoleColor::YELLOW);
		Console::println("  \\___ \\|  __| | . ` |  | |    | | | . ` |  __| | |    ", ConsoleColor::YELLOW);
		Console::println("  ____) | |____| |\\  |  | |   _| |_| |\\  | |____| |____", ConsoleColor::YELLOW);
		Console::println(" |_____/|______|_| \\_|  |_|  |_____|_| \\_|______|______|", ConsoleColor::YELLOW);
		Console::println("  ====================================================================", ConsoleColor::CYAN);
		Console::println("");
		Console::println("  Driver Analysis Tool for Security Researchers", ConsoleColor::GRAY);
		Console::println("  Version 1.0.0", ConsoleColor::GRAY);
		Console::println("");
	}

	void CLI::printUsage() {
		printBanner();
		Console::println("USAGE:", ConsoleColor::BRIGHT_YELLOW);
		Console::println("  Sentinel.exe <driver.sys> [options]", ConsoleColor::CYAN);
		Console::println("");
		Console::println("OPTIONS:", ConsoleColor::BRIGHT_YELLOW);
		Console::println("  -h, --help            Show this help message", ConsoleColor::DEFAULT);
		Console::println("  -v, --verbose         Enable verbose output", ConsoleColor::DEFAULT);
		Console::println("  --ignore-signature    Skip certificate validation (for unsigned test drivers)", ConsoleColor::DEFAULT);
		Console::println("  --version             Show version information", ConsoleColor::DEFAULT);
		Console::println("");
		Console::println("EXAMPLES:", ConsoleColor::BRIGHT_YELLOW);
		Console::println("  Sentinel.exe mydriver.sys", ConsoleColor::CYAN);
		Console::println("  Sentinel.exe mydriver.sys --verbose", ConsoleColor::CYAN);
		Console::println("  Sentinel.exe unsigned.sys --ignore-signature", ConsoleColor::CYAN);
		Console::println("");
	}

	void CLI::printVersion() {
		Console::println("Sentinel v1.0.0", ConsoleColor::CYAN);
		Console::println("Driver Analysis Tool", ConsoleColor::GRAY);
		Console::println("Copyright (c) 2025 Security Research", ConsoleColor::GRAY);
	}

	bool CLI::isFlag(const std::string& arg) {
		return !arg.empty() && arg[0] == '-';
	}

} // namespace Sentinel

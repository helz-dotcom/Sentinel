#pragma once

#include <string>
#include <vector>

namespace Sentinel {

	struct CLIOptions {
		std::string filePath;
		bool verbose;
		bool showHelp;
		bool showVersion;
		bool ignoreSignature;

		CLIOptions() : verbose(false), showHelp(false), showVersion(false), ignoreSignature(false) {}
	};

	class CLI {
	public:
		static CLIOptions parse(int argc, char* argv[]);
		static void printUsage();
		static void printVersion();
		static void printBanner();

	private:
		static bool isFlag(const std::string& arg);
	};

} // namespace Sentinel

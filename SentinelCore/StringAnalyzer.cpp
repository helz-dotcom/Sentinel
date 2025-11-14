#include "StringAnalyzer.h"
#include "SignatureDB.h"
#include <unordered_set>

namespace Sentinel {

	void StringAnalyzer::analyze(const PEParser& parser, AnalysisResult& result) {
		if (!parser.isLoaded()) {
			return;
		}

		const auto& sigDB = SignatureDB::getInstance();

		// extract ASCII strings
		auto asciiStrings = extractStrings(parser.getData(), parser.getSize());

		// extract Unicode strings
		auto unicodeStrings = extractUnicodeStrings(parser.getData(), parser.getSize());

		// combine and deduplicate
		std::unordered_set<std::string> allStrings;
		allStrings.insert(asciiStrings.begin(), asciiStrings.end());
		allStrings.insert(unicodeStrings.begin(), unicodeStrings.end());

		// match against signatures
		std::unordered_set<std::string> reportedPatterns; // avoid duplicate findings

		for (const auto& str : allStrings) {
			auto matches = sigDB.getMatchingStrings(str);
			for (const auto& match : matches) {
				// avoid duplicate findings for same pattern
				if (reportedPatterns.find(match.pattern) != reportedPatterns.end()) {
					continue;
				}
				reportedPatterns.insert(match.pattern);

				result.addFinding(
					FindingCategory::STRING,
					match.severity,
					"String Signature: " + match.pattern,
					match.description,
					0,
					"Found in string: \"" + str + "\"",
					match.confidence
				);
			}
		}
	}

	std::vector<std::string> StringAnalyzer::extractStrings(const byte* data, size_t size, size_t minLength) {
		std::vector<std::string> strings;
		std::string current;

		for (size_t i = 0; i < size; i++) {
			if (isReadableAscii(data[i])) {
				current += static_cast<char>(data[i]);
			}
			else {
				if (current.length() >= minLength) {
					strings.push_back(current);
				}
				current.clear();
			}
		}

		// don't forget last string
		if (current.length() >= minLength) {
			strings.push_back(current);
		}

		return strings;
	}

	std::vector<std::string> StringAnalyzer::extractUnicodeStrings(const byte* data, size_t size, size_t minLength) {
		std::vector<std::string> strings;
		std::string current;

		for (size_t i = 0; i + 1 < size; i += 2) {
			// check for ASCII character in UTF-16 LE (null second byte)
			if (isReadableAscii(data[i]) && data[i + 1] == 0) {
				current += static_cast<char>(data[i]);
			}
			else {
				if (current.length() >= minLength) {
					strings.push_back(current);
				}
				current.clear();
			}
		}

		// don't forget last string
		if (current.length() >= minLength) {
			strings.push_back(current);
		}

		return strings;
	}

	bool StringAnalyzer::isReadableAscii(byte c) {
		return (c >= 32 && c <= 126) || c == '\t' || c == '\n' || c == '\r';
	}

} // namespace Sentinel

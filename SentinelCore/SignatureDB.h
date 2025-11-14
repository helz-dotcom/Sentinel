#pragma once

#include "Types.h"
#include <string>
#include <unordered_map>
#include <vector>
#include <unordered_set>

namespace Sentinel {

	struct APISignature {
		std::string name;
		Severity severity;
		std::string description;
		float confidence; // detection likelihood (0.0-1.0)
	};

	struct StringSignature {
		std::string pattern;
		Severity severity;
		std::string description;
		bool caseSensitive;
		float confidence; // detection likelihood (0.0-1.0)
	};

	struct SectionSignature {
		std::string description;
		float confidence; // detection likelihood (0.0-1.0)
	};

	class SignatureDB {
	public:
		static const SignatureDB& getInstance();

		// query methods
		const APISignature* getAPISignature(const std::string& apiName) const;
		const SectionSignature* getSectionSignature(const std::string& sectionName) const;
		std::vector<StringSignature> getMatchingStrings(const std::string& text) const;

		// signature categories
		const std::unordered_map<std::string, APISignature>& getCriticalAPIs() const { return criticalAPIs; }
		const std::unordered_map<std::string, APISignature>& getHighRiskAPIs() const { return highRiskAPIs; }
		const std::unordered_map<std::string, APISignature>& getMediumRiskAPIs() const { return mediumRiskAPIs; }

	private:
		SignatureDB();
		void initializeAPISignatures();
		void initializeStringSignatures();
		void initializeSectionSignatures();

		// api signatures by severity
		std::unordered_map<std::string, APISignature> criticalAPIs;
		std::unordered_map<std::string, APISignature> highRiskAPIs;
		std::unordered_map<std::string, APISignature> mediumRiskAPIs;

		// string patterns
		std::vector<StringSignature> stringSignatures;

		// section signatures
		std::unordered_map<std::string, SectionSignature> sectionSignatures;
	};

} // namespace Sentinel

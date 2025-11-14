#pragma once

#include "Types.h"
#include <string>

namespace Sentinel {

	struct CertificateInfo {
		bool isSigned;
		bool isValid;
		bool isTrusted;
		std::string signerName;
		std::string errorMessage;

		CertificateInfo() : isSigned(false), isValid(false), isTrusted(false) {}
	};

	class CertValidator {
	public:
		static void analyze(const std::string& filePath, AnalysisResult& result);
		static CertificateInfo validateSignature(const std::string& filePath);

	private:
		static std::string getSignerName(const std::wstring& filePath);
	};

} // namespace Sentinel

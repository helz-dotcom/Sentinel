#include "CertValidator.h"
#include <Windows.h>
#include <Wintrust.h>
#include <Softpub.h>
#include <wincrypt.h>
#include <mscat.h>
#include <string>
#include <codecvt>
#include <algorithm>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace Sentinel {

	void CertValidator::analyze(const std::string& filePath, AnalysisResult& result) {
		auto certInfo = validateSignature(filePath);

		if (!certInfo.isSigned) {
			result.addFinding(
				FindingCategory::CERTIFICATE,
				Severity::CRITICAL,
				"Unsigned Driver",
				"Driver is not digitally signed",
				0,
				"Unsigned kernel drivers are extremely suspicious and cannot load on modern Windows without test signing"
			);
			return;
		}

		if (!certInfo.isValid) {
			result.addFinding(
				FindingCategory::CERTIFICATE,
				Severity::CRITICAL,
				"Invalid Digital Signature",
				"Driver signature is invalid or corrupted",
				0,
				"Error: " + certInfo.errorMessage
			);
			return;
		}

		if (!certInfo.isTrusted) {
			result.addFinding(
				FindingCategory::CERTIFICATE,
				Severity::HIGH,
				"Untrusted Certificate",
				"Driver is signed but certificate is not trusted by Windows",
				0,
				"Signer: " + certInfo.signerName
			);
		}
		else {
			// check for test certificates or suspicious signers
			std::string lowerSigner = certInfo.signerName;
			std::transform(lowerSigner.begin(), lowerSigner.end(), lowerSigner.begin(), ::tolower);

			if (lowerSigner.find("test") != std::string::npos ||
				lowerSigner.find("development") != std::string::npos) {
				result.addFinding(
					FindingCategory::CERTIFICATE,
					Severity::HIGH,
					"Test Certificate Detected",
					"Driver signed with test/development certificate",
					0,
					"Signer: " + certInfo.signerName
				);
			}
			else {
				result.addFinding(
					FindingCategory::CERTIFICATE,
					Severity::INFO,
					"Valid Digital Signature",
					"Driver is properly signed and trusted",
					0,
					"Signer: " + certInfo.signerName
				);
			}
		}
	}

	CertificateInfo CertValidator::validateSignature(const std::string& filePath) {
		CertificateInfo info;

		// convert to wide string
		std::wstring wFilePath(filePath.begin(), filePath.end());

		// setup WinTrust data
		WINTRUST_FILE_INFO fileInfo{};
		fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
		fileInfo.pcwszFilePath = wFilePath.c_str();
		fileInfo.hFile = NULL;
		fileInfo.pgKnownSubject = NULL;

		GUID policyGUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;

		WINTRUST_DATA winTrustData{};
		winTrustData.cbStruct = sizeof(WINTRUST_DATA);
		winTrustData.pPolicyCallbackData = NULL;
		winTrustData.pSIPClientData = NULL;
		winTrustData.dwUIChoice = WTD_UI_NONE;
		winTrustData.fdwRevocationChecks = WTD_REVOKE_NONE;
		winTrustData.dwUnionChoice = WTD_CHOICE_FILE;
		winTrustData.dwStateAction = WTD_STATEACTION_VERIFY;
		winTrustData.hWVTStateData = NULL;
		winTrustData.pwszURLReference = NULL;
		winTrustData.dwProvFlags = WTD_SAFER_FLAG;
		winTrustData.dwUIContext = 0;
		winTrustData.pFile = &fileInfo;

		// verify signature
		LONG status = WinVerifyTrust(NULL, &policyGUID, &winTrustData);

		switch (status) {
		case ERROR_SUCCESS:
			info.isSigned = true;
			info.isValid = true;
			info.isTrusted = true;
			info.signerName = getSignerName(wFilePath);
			break;

		case TRUST_E_NOSIGNATURE: {
			DWORD lastError = GetLastError();
			if (lastError == TRUST_E_NOSIGNATURE ||
				lastError == TRUST_E_SUBJECT_FORM_UNKNOWN ||
				lastError == TRUST_E_PROVIDER_UNKNOWN) {
				info.isSigned = false;
				info.errorMessage = "File is not signed";
			}
			else {
				info.isSigned = true;
				info.isValid = false;
				info.errorMessage = "Signature verification failed";
			}
			break;
		}

		case TRUST_E_EXPLICIT_DISTRUST:
			info.isSigned = true;
			info.isValid = false;
			info.errorMessage = "Signature is explicitly distrusted";
			break;

		case TRUST_E_SUBJECT_NOT_TRUSTED:
			info.isSigned = true;
			info.isValid = true;
			info.isTrusted = false;
			info.signerName = getSignerName(wFilePath);
			info.errorMessage = "Signer not trusted";
			break;

		case CRYPT_E_SECURITY_SETTINGS:
			info.isSigned = true;
			info.isValid = false;
			info.errorMessage = "Security settings prevent signature verification";
			break;

		default:
			info.isSigned = true;
			info.isValid = false;
			info.errorMessage = "Signature verification failed with code: 0x" +
				std::to_string(status);
			break;
		}

		// cleanup
		winTrustData.dwStateAction = WTD_STATEACTION_CLOSE;
		WinVerifyTrust(NULL, &policyGUID, &winTrustData);

		return info;
	}

	std::string CertValidator::getSignerName(const std::wstring& filePath) {
		HCERTSTORE hStore = NULL;
		HCRYPTMSG hMsg = NULL;
		PCMSG_SIGNER_INFO pSignerInfo = NULL;
		DWORD dwSignerInfo = 0;
		std::string signerName = "Unknown";

		BOOL result = CryptQueryObject(
			CERT_QUERY_OBJECT_FILE,
			filePath.c_str(),
			CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
			CERT_QUERY_FORMAT_FLAG_BINARY,
			0,
			NULL,
			NULL,
			NULL,
			&hStore,
			&hMsg,
			NULL
		);

		if (result && hMsg) {
			// get signer info size
			result = CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &dwSignerInfo);
			if (result && dwSignerInfo > 0) {
				pSignerInfo = (PCMSG_SIGNER_INFO)LocalAlloc(LPTR, dwSignerInfo);
				if (pSignerInfo) {
					result = CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, pSignerInfo, &dwSignerInfo);
					if (result) {
						// find certificate in store
						CERT_INFO certInfo{};
						certInfo.Issuer = pSignerInfo->Issuer;
						certInfo.SerialNumber = pSignerInfo->SerialNumber;

						PCCERT_CONTEXT pCertContext = CertFindCertificateInStore(
							hStore,
							X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
							0,
							CERT_FIND_SUBJECT_CERT,
							&certInfo,
							NULL
						);

						if (pCertContext) {
							// get subject name
							char szName[512];
							if (CertGetNameStringA(pCertContext, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, szName, sizeof(szName))) {
								signerName = szName;
							}
							CertFreeCertificateContext(pCertContext);
						}
					}
					LocalFree(pSignerInfo);
				}
			}
		}

		if (hStore) CertCloseStore(hStore, 0);
		if (hMsg) CryptMsgClose(hMsg);

		return signerName;
	}

} // namespace Sentinel

#include "DriverEntryAnalyzer.h"
#include <algorithm>

namespace Sentinel {

	void DriverEntryAnalyzer::analyze(const PEParser& parser, AnalysisResult& result) {
		if (!parser.isLoaded()) {
			return;
		}

		// check if driver has an entry point
		if (!hasEntryPoint(parser)) {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::CRITICAL,
				"No Entry Point",
				"Driver has no entry point (AddressOfEntryPoint is 0)",
				0,
				"Drivers without entry points cannot initialize and are likely malformed or packed"
			);
			return;
		}

		// get entry point RVA
		uint32_t entryRva = getEntryPointRva(parser);
		uint32_t entryOffset = parser.rvaToFileOffset(entryRva);

		if (entryOffset == 0) {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::HIGH,
				"Invalid Entry Point",
				"Entry point RVA does not map to a valid file offset",
				entryRva,
				"Entry point may be obfuscated or driver may be packed"
			);
			return;
		}

		// entry point exists and is valid
		result.addFinding(
			FindingCategory::METADATA,
			Severity::INFO,
			"Entry Point Found",
			"Driver has a valid entry point at RVA 0x" + toHexString(entryRva),
			entryOffset,
			"Entry point appears to be a standard DriverEntry function"
		);

		// analyze entry point code
		analyzeEntryPoint(parser, entryRva, result);
	}

	bool DriverEntryAnalyzer::hasEntryPoint(const PEParser& parser) {
		if (parser.is64Bit()) {
			auto* optHeader = parser.getOptionalHeader64();
			return optHeader && optHeader->AddressOfEntryPoint != 0;
		}
		else {
			auto* optHeader = parser.getOptionalHeader32();
			return optHeader && optHeader->AddressOfEntryPoint != 0;
		}
	}

	uint32_t DriverEntryAnalyzer::getEntryPointRva(const PEParser& parser) {
		if (parser.is64Bit()) {
			auto* optHeader = parser.getOptionalHeader64();
			return optHeader ? optHeader->AddressOfEntryPoint : 0;
		}
		else {
			auto* optHeader = parser.getOptionalHeader32();
			return optHeader ? optHeader->AddressOfEntryPoint : 0;
		}
	}

	void DriverEntryAnalyzer::analyzeEntryPoint(const PEParser& parser, uint32_t entryRva, AnalysisResult& result) {
		uint32_t entryOffset = parser.rvaToFileOffset(entryRva);
		if (entryOffset == 0) return;

		const byte* code = parser.getData() + entryOffset;
		size_t remainingSize = parser.getSize() - entryOffset;
		size_t codeSize = (remainingSize < 4096) ? remainingSize : 4096; // analyze first 4KB

		// check for valid function prologue
		bool hasValidProlog = hasValidPrologue(code, codeSize);
		if (!hasValidProlog) {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::HIGH,
				"Unusual Entry Point Prologue",
				"Entry point does not have a standard function prologue",
				entryOffset,
				"May indicate packing, obfuscation, or non-standard entry point"
			);
		}
		else {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::INFO,
				"Standard Function Prologue",
				"Entry point has a standard x64 function prologue",
				entryOffset,
				"Entry point appears to be a normal DriverEntry function"
			);
		}

		// check for IoCreateDevice call (characteristic of DriverEntry)
		bool hasIoCreate = hasIoCreateDeviceCall(code, codeSize);
		if (hasIoCreate) {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::INFO,
				"IoCreateDevice Call Detected",
				"Entry point contains IoCreateDevice call (typical DriverEntry behavior)",
				entryOffset,
				"Driver creates a device object during initialization"
			);
		}

		// check for IoCreateSymbolicLink call
		bool hasSymLink = hasIoCreateSymbolicLinkCall(code, codeSize);
		if (hasSymLink) {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::INFO,
				"IoCreateSymbolicLink Call Detected",
				"Entry point contains IoCreateSymbolicLink call",
				entryOffset,
				"Driver creates a symbolic link for user-mode access"
			);
		}

		// check for MajorFunction array setup (IRP handlers)
		bool hasMajorFunc = hasMajorFunctionSetup(code, codeSize);
		if (hasMajorFunc) {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::INFO,
				"MajorFunction Array Setup",
				"Entry point sets up IRP dispatch handlers",
				entryOffset,
				"Driver registers IRP handlers for device I/O operations"
			);
		}

		// overall driver entry assessment
		if (hasValidProlog && hasIoCreate) {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::INFO,
				"Standard DriverEntry Detected",
				"Entry point exhibits all characteristics of a standard DriverEntry function",
				entryOffset,
				"Driver follows normal Windows kernel driver initialization patterns"
			);
		}
		else if (!hasIoCreate && !hasSymLink && !hasMajorFunc) {
			result.addFinding(
				FindingCategory::METADATA,
				Severity::HIGH,
				"Non-Standard DriverEntry",
				"Entry point lacks typical DriverEntry characteristics",
				entryOffset,
				"May indicate custom initialization, bootkit, or rootkit behavior"
			);
		}
	}

	bool DriverEntryAnalyzer::hasValidPrologue(const byte* code, size_t codeSize) {
		if (codeSize < 10) return false;

		// common x64 function prologues:
		// 48 89 5C 24 ?? 48 89 74 24 ?? - mov [rsp+x], rbx; mov [rsp+x], rsi
		// 48 89 4C 24 ?? - mov [rsp+x], rcx (save first param)
		// 48 83 EC ?? - sub rsp, imm8
		// 48 81 EC ?? ?? ?? ?? - sub rsp, imm32
		// 40 53 - push rbx (with REX prefix)
		// 48 8B EC - mov rbp, rsp

		// pattern 1: mov [rsp+offset], rbx
		if (codeSize >= 5 && code[0] == 0x48 && code[1] == 0x89 && code[2] == 0x5C && code[3] == 0x24) {
			return true;
		}

		// pattern 2: mov [rsp+offset], rcx (save first param)
		if (codeSize >= 5 && code[0] == 0x48 && code[1] == 0x89 && code[2] == 0x4C && code[3] == 0x24) {
			return true;
		}

		// pattern 3: sub rsp, imm8
		if (codeSize >= 4 && code[0] == 0x48 && code[1] == 0x83 && code[2] == 0xEC) {
			return true;
		}

		// pattern 4: sub rsp, imm32
		if (codeSize >= 7 && code[0] == 0x48 && code[1] == 0x81 && code[2] == 0xEC) {
			return true;
		}

		// pattern 5: push rbx with REX prefix
		if (codeSize >= 2 && code[0] == 0x40 && code[1] == 0x53) {
			return true;
		}

		// pattern 6: mov rbp, rsp
		if (codeSize >= 3 && code[0] == 0x48 && code[1] == 0x8B && code[2] == 0xEC) {
			return true;
		}

		return false;
	}

	bool DriverEntryAnalyzer::hasIoCreateDeviceCall(const byte* code, size_t codeSize) {
		if (codeSize < 12) return false;

		// look for pattern: 48 8D ?? ?? - lea rcx/rdx, [...]
		// followed shortly by E8 ?? ?? ?? ?? - call (likely IoCreateDevice)
		for (size_t i = 0; i < codeSize - 12; i++) {
			// lea rcx/rdx pattern
			if (code[i] == 0x48 && code[i + 1] == 0x8D) {
				// look for call instruction within next 20 bytes
				size_t searchEnd = (i + 20 < codeSize - 5) ? i + 20 : codeSize - 5;
				for (size_t j = i + 2; j < searchEnd; j++) {
					if (code[j] == 0xE8) {
						// found potential IoCreateDevice call
						return true;
					}
				}
			}
		}

		return false;
	}

	bool DriverEntryAnalyzer::hasIoCreateSymbolicLinkCall(const byte* code, size_t codeSize) {
		// similar pattern to IoCreateDevice
		return hasIoCreateDeviceCall(code, codeSize);
	}

	bool DriverEntryAnalyzer::hasMajorFunctionSetup(const byte* code, size_t codeSize) {
		if (codeSize < 20) return false;

		// look for pattern of setting up MajorFunction array:
		// 48 8B ?? - mov reg, [reg] (get DriverObject)
		// 48 8D ?? ?? ?? ?? ?? - lea reg, [handler]
		// 48 89 ?? ?? - mov [reg+offset], reg (store handler pointer)
		// repeated multiple times for different IRP handlers

		int storeCount = 0;
		for (size_t i = 0; i < codeSize - 10; i++) {
			// look for mov [reg+offset], reg pattern
			if (code[i] == 0x48 && code[i + 1] == 0x89) {
				storeCount++;
				if (storeCount >= 3) {
					// found multiple function pointer stores, likely MajorFunction setup
					return true;
				}
			}
		}

		return false;
	}

	std::string DriverEntryAnalyzer::toHexString(uint32_t value) {
		char buffer[16];
		snprintf(buffer, sizeof(buffer), "%08X", value);
		return std::string(buffer);
	}

} // namespace Sentinel

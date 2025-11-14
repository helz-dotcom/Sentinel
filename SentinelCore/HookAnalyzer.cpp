#include "HookAnalyzer.h"
#include <algorithm>

namespace Sentinel {

	void HookAnalyzer::analyze(const PEParser& parser, AnalysisResult& result) {
		if (!parser.isLoaded()) {
			return;
		}

		// detect various hook types
		detectInlineHooks(parser, result);
		detectIATHooks(parser, result);
		detectCallbackRegistrations(parser, result);
		detectSSDTHookPatterns(parser, result);
	}

	void HookAnalyzer::detectInlineHooks(const PEParser& parser, AnalysisResult& result) {
		// scan executable sections for inline hook patterns
		auto sections = parser.getSections();
		int suspiciousHookCount = 0;
		int totalJumpsFound = 0;

		for (const auto& section : sections) {
			// only scan executable sections
			if (!(section.characteristics & 0x20000000)) { // IMAGE_SCN_MEM_EXECUTE
				continue;
			}

			uint32_t offset = parser.rvaToFileOffset(section.virtualAddress);
			if (offset == 0) continue;

			const byte* code = parser.getData() + offset;
			size_t codeSize = (section.rawSize < section.virtualSize) ? section.rawSize : section.virtualSize;

			// smart function boundary detection
			std::vector<size_t> functionStarts = findFunctionStarts(code, codeSize);

			// check for inline hooks at function starts
			for (size_t funcStart : functionStarts) {
				if (funcStart + 15 > codeSize) continue;

				HookInfo hookInfo;
				if (isInlineHookAtPrologue(code, funcStart, codeSize, section, hookInfo)) {
					suspiciousHookCount++;
					totalJumpsFound++;

					if (suspiciousHookCount <= 5 && hookInfo.confidence >= 0.6f) {
						result.addFinding(
							FindingCategory::PATTERN,
							Severity::HIGH,
							"Suspicious Inline Hook Detected",
							"Potential inline hook at function start: " + hookInfo.type,
							offset + static_cast<uint32_t>(funcStart),
							"Offset: 0x" + toHexString(static_cast<uint32_t>(offset + funcStart)) +
							" in section " + section.name + " | " + hookInfo.details,
							hookInfo.confidence
						);
					}
				}
			}
		}

		if (suspiciousHookCount > 5) {
			float confidence = (suspiciousHookCount > 10) ? 0.9f : 0.7f;
			result.addFinding(
				FindingCategory::PATTERN,
				Severity::CRITICAL,
				"Multiple Inline Hooks Detected",
				std::to_string(suspiciousHookCount) + " suspicious inline hook patterns found",
				0,
				"Driver contains extensive hooking infrastructure",
				confidence
			);
		}
		else if (suspiciousHookCount > 0) {
			result.addFinding(
				FindingCategory::PATTERN,
				Severity::HIGH,
				"Inline Hooks Present",
				std::to_string(suspiciousHookCount) + " inline hook patterns detected",
				0,
				"Driver may be hooking system functions",
				0.7f
			);
		}
	}

	std::vector<size_t> HookAnalyzer::findFunctionStarts(const byte* code, size_t codeSize) {
		std::vector<size_t> starts;

		// heuristic: look for function prologues after padding or RET instructions
		for (size_t i = 0; i < codeSize - 15; i++) {
			bool isPotentialStart = false;

			// check if preceded by padding (CC CC CC = int3 padding)
			if (i >= 3 && code[i - 1] == 0xCC && code[i - 2] == 0xCC && code[i - 3] == 0xCC) {
				isPotentialStart = true;
			}

			// check if preceded by RET (C3 or C2)
			if (i >= 1 && (code[i - 1] == 0xC3 || code[i - 1] == 0xC2)) {
				isPotentialStart = true;
			}

			// check for function prologue patterns
			if (hasStandardPrologue(code + i, codeSize - i)) {
				isPotentialStart = true;
			}

			if (isPotentialStart) {
				starts.push_back(i);
			}
		}

		// always include offset 0 (first function in section)
		if (!starts.empty() && starts[0] != 0) {
			starts.insert(starts.begin(), 0);
		}
		else if (starts.empty()) {
			starts.push_back(0);
		}

		return starts;
	}

	bool HookAnalyzer::hasStandardPrologue(const byte* code, size_t remainingSize) {
		if (remainingSize < 4) return false;

		// common x64 prologues:
		// 48 89 5C 24 - mov [rsp+x], rbx
		// 48 89 4C 24 - mov [rsp+x], rcx
		// 48 83 EC    - sub rsp, imm8
		// 48 81 EC    - sub rsp, imm32
		// 40 53       - push rbx (REX)
		// 48 8B EC    - mov rbp, rsp

		if (code[0] == 0x48 && code[1] == 0x89 && (code[2] == 0x5C || code[2] == 0x4C) && code[3] == 0x24) {
			return true;
		}

		if (code[0] == 0x48 && code[1] == 0x83 && code[2] == 0xEC) {
			return true;
		}

		if (code[0] == 0x48 && code[1] == 0x81 && code[2] == 0xEC) {
			return true;
		}

		if (code[0] == 0x40 && code[1] == 0x53) {
			return true;
		}

		if (code[0] == 0x48 && code[1] == 0x8B && code[2] == 0xEC) {
			return true;
		}

		return false;
	}

	bool HookAnalyzer::isInlineHookAtPrologue(const byte* code, size_t offset, size_t codeSize,
		const SectionInfo& section, HookInfo& hookInfo) {

		if (offset + 12 > codeSize) return false;

		hookInfo.confidence = 0.0f;

		// check for E9 (relative jump) at function start
		if (code[offset] == 0xE9) {
			// calculate jump distance
			int32_t displacement = *reinterpret_cast<const int32_t*>(code + offset + 1);
			int64_t targetOffset = static_cast<int64_t>(offset) + 5 + displacement;

			hookInfo.type = "Relative Jump (E9)";
			hookInfo.details = "Jump distance: " + std::to_string(displacement) + " bytes";

			// confidence scoring
			if (offset <= 5) {
				// jump at very start of section - highly suspicious
				hookInfo.confidence = 0.9f;
			}
			else if (displacement < -1000 || displacement > 1000) {
				// long jump - suspicious
				hookInfo.confidence = 0.7f;
			}
			else if (targetOffset < 0 || targetOffset >= static_cast<int64_t>(codeSize)) {
				// jump outside section - very suspicious
				hookInfo.confidence = 0.95f;
			}
			else {
				// short jump within section - likely normal control flow
				hookInfo.confidence = 0.2f;
			}

			return true;
		}

		// check for FF 25 (absolute jump) at function start
		if (offset + 6 <= codeSize && code[offset] == 0xFF && code[offset + 1] == 0x25) {
			hookInfo.type = "Absolute Indirect Jump (FF 25)";
			hookInfo.details = "Indirect jump via RIP-relative offset";

			// absolute jumps at function start are very suspicious
			hookInfo.confidence = 0.85f;

			return true;
		}

		// check for MOV RAX + JMP RAX trampoline
		if (offset + 12 <= codeSize &&
			code[offset] == 0x48 && code[offset + 1] == 0xB8 &&
			code[offset + 10] == 0xFF && code[offset + 11] == 0xE0) {

			hookInfo.type = "MOV RAX + JMP RAX Trampoline";
			hookInfo.details = "12-byte trampoline pattern";
			hookInfo.confidence = 0.95f; // this is highly unusual in legitimate code

			return true;
		}

		return false;
	}

	bool HookAnalyzer::isInlineHookPattern(const byte* code, size_t offset, size_t codeSize) {
		return isRelativeJump(code, offset) ||
			isAbsoluteJump(code, offset) ||
			isTrampolinePattern(code, offset);
	}

	bool HookAnalyzer::isRelativeJump(const byte* code, size_t offset) {
		return code[offset] == 0xE9;
	}

	bool HookAnalyzer::isAbsoluteJump(const byte* code, size_t offset) {
		return code[offset] == 0xFF && code[offset + 1] == 0x25;
	}

	bool HookAnalyzer::isTrampolinePattern(const byte* code, size_t offset) {
		return code[offset] == 0x48 &&
			code[offset + 1] == 0xB8 &&
			code[offset + 10] == 0xFF &&
			code[offset + 11] == 0xE0;
	}

	void HookAnalyzer::detectIATHooks(const PEParser& parser, AnalysisResult& result) {
		// analyze import address table for unusual entries
		auto imports = parser.getImports();
		int unusualCount = 0;

		for (const auto& import : imports) {
			if (import.rva != 0) {
				if (isIATEntryUnusual(parser, import.rva)) {
					unusualCount++;

					if (unusualCount <= 3) {
						result.addFinding(
							FindingCategory::IMPORT,
							Severity::MEDIUM,
							"Unusual IAT Entry",
							"Import '" + import.functionName + "' has unusual target address",
							import.rva,
							"IAT entry may be hooked or modified",
							0.6f
						);
					}
				}
			}
		}

		if (unusualCount > 3) {
			result.addFinding(
				FindingCategory::IMPORT,
				Severity::HIGH,
				"Multiple IAT Anomalies",
				std::to_string(unusualCount) + " unusual IAT entries detected",
				0,
				"Import table may be hooked or modified extensively",
				0.7f
			);
		}
	}

	bool HookAnalyzer::isIATEntryUnusual(const PEParser& parser, uint32_t rva) {
		// get the section containing this RVA
		auto* section = parser.getSectionByRva(rva);
		if (!section) return false;

		// IAT entries pointing to writable sections are suspicious
		if (section->Characteristics & 0x80000000) { // IMAGE_SCN_MEM_WRITE
			return true;
		}

		return false;
	}

	void HookAnalyzer::detectCallbackRegistrations(const PEParser& parser, AnalysisResult& result) {
		// scan for callback registration patterns
		auto sections = parser.getSections();
		bool foundCallbacks = false;

		for (const auto& section : sections) {
			if (!(section.characteristics & 0x20000000)) { // IMAGE_SCN_MEM_EXECUTE
				continue;
			}

			uint32_t offset = parser.rvaToFileOffset(section.virtualAddress);
			if (offset == 0) continue;

			const byte* code = parser.getData() + offset;
			size_t codeSize = (section.rawSize < section.virtualSize) ? section.rawSize : section.virtualSize;

			if (hasCallbackRegistration(code, codeSize)) {
				foundCallbacks = true;
				result.addFinding(
					FindingCategory::PATTERN,
					Severity::MEDIUM,
					"Callback Registration Detected",
					"Driver registers kernel callbacks for monitoring or interception",
					offset,
					"Found in section " + section.name,
					0.85f
				);
				break; // only report once
			}
		}
	}

	bool HookAnalyzer::hasCallbackRegistration(const byte* code, size_t codeSize) {
		if (codeSize < 12) return false;

		// look for callback registration patterns:
		// 48 8D 0D ?? ?? ?? ?? - lea rcx, [callback]
		// E8 ?? ?? ?? ?? - call (registration function)

		for (size_t i = 0; i < codeSize - 12; i++) {
			// lea rcx, [rip+offset] pattern
			if (code[i] == 0x48 && code[i + 1] == 0x8D && code[i + 2] == 0x0D) {
				// look for call within next 10 bytes
				size_t searchEnd = (i + 17 < codeSize - 5) ? i + 17 : codeSize - 5;
				for (size_t j = i + 7; j < searchEnd; j++) {
					if (code[j] == 0xE8) {
						return true;
					}
				}
			}
		}

		return false;
	}

	void HookAnalyzer::detectSSDTHookPatterns(const PEParser& parser, AnalysisResult& result) {
		// detect legacy SSDT hooking patterns
		auto sections = parser.getSections();
		bool foundSSDTPattern = false;

		for (const auto& section : sections) {
			if (!(section.characteristics & 0x20000000)) { // IMAGE_SCN_MEM_EXECUTE
				continue;
			}

			uint32_t offset = parser.rvaToFileOffset(section.virtualAddress);
			if (offset == 0) continue;

			const byte* code = parser.getData() + offset;
			size_t codeSize = (section.rawSize < section.virtualSize) ? section.rawSize : section.virtualSize;

			if (hasSSDTHookPattern(code, codeSize)) {
				foundSSDTPattern = true;
				result.addFinding(
					FindingCategory::PATTERN,
					Severity::CRITICAL,
					"SSDT Hook Pattern Detected",
					"Driver contains SSDT hooking patterns (rootkit behavior)",
					offset,
					"SSDT hooking is used by rootkits to intercept system calls",
					0.9f
				);
				break;
			}
		}
	}

	bool HookAnalyzer::hasSSDTHookPattern(const byte* code, size_t codeSize) {
		if (codeSize < 20) return false;

		// SSDT hooking typically involves:
		// 1. Getting KeServiceDescriptorTable address
		// 2. Modifying ServiceTableBase entries
		// 3. Disabling write protection (CR0 manipulation)

		// look for CR0 manipulation pattern (disable/enable write protection):
		// 0F 20 C0 - mov rax, cr0
		// 48 25 ?? ?? ?? ?? - and rax, ~CR0_WP
		// 0F 22 C0 - mov cr0, rax

		for (size_t i = 0; i < codeSize - 10; i++) {
			// mov rax, cr0
			if (code[i] == 0x0F && code[i + 1] == 0x20 && code[i + 2] == 0xC0) {
				// look for and instruction within next 10 bytes
				size_t searchEnd1 = (i + 13 < codeSize - 3) ? i + 13 : codeSize - 3;
				for (size_t j = i + 3; j < searchEnd1; j++) {
					if (code[j] == 0x48 && code[j + 1] == 0x25) {
						// look for mov cr0, rax within next 10 bytes
						size_t searchEnd2 = (j + 16 < codeSize - 3) ? j + 16 : codeSize - 3;
						for (size_t k = j + 6; k < searchEnd2; k++) {
							if (code[k] == 0x0F && code[k + 1] == 0x22 && code[k + 2] == 0xC0) {
								return true;
							}
						}
					}
				}
			}
		}

		return false;
	}

	std::string HookAnalyzer::toHexString(uint32_t value) {
		char buffer[16];
		snprintf(buffer, sizeof(buffer), "%08X", value);
		return std::string(buffer);
	}

} // namespace Sentinel

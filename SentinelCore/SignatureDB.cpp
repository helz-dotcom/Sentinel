#include "SignatureDB.h"
#include <algorithm>
#include <Windows.h>

namespace Sentinel {

	const SignatureDB& SignatureDB::getInstance() {
		static SignatureDB instance;
		return instance;
	}

	SignatureDB::SignatureDB() {
		initializeAPISignatures();
		initializeStringSignatures();
		initializeSectionSignatures();
	}

	void SignatureDB::initializeAPISignatures() {
		// NOTE: Anti-cheats generally DON'T flag drivers just for importing these APIs
		// Legitimate drivers (debuggers, profilers, system tools) use them frequently
		// Detection happens via STRING SIGNATURES and COMBINATIONS, not individual API imports

		// APIs that are COMMONLY USED by legitimate drivers - INFORMATIONAL ONLY
		mediumRiskAPIs = {
			{"KeStackAttachProcess", {"KeStackAttachProcess", Severity::INFO, "Process context switching (used by debuggers, profilers, etc.)", 0.3f}},
			{"PsGetProcessPeb", {"PsGetProcessPeb", Severity::INFO, "Access process PEB (used by system utilities)", 0.3f}},
			{"MmCopyVirtualMemory", {"MmCopyVirtualMemory", Severity::LOW, "Cross-process memory copy (debuggers use this)", 0.4f}},
			{"ZwReadVirtualMemory", {"ZwReadVirtualMemory", Severity::LOW, "Read process memory (debuggers use this)", 0.4f}},
			{"ZwWriteVirtualMemory", {"ZwWriteVirtualMemory", Severity::LOW, "Write process memory (debuggers use this)", 0.4f}},
			{"PsSetLoadImageNotifyRoutine", {"PsSetLoadImageNotifyRoutine", Severity::INFO, "Monitor DLL loads (common in security software)", 0.3f}},
			{"PsSetCreateProcessNotifyRoutine", {"PsSetCreateProcessNotifyRoutine", Severity::INFO, "Monitor process creation (common in security software)", 0.3f}},
			{"ObRegisterCallbacks", {"ObRegisterCallbacks", Severity::INFO, "Register object callbacks (used by security products)", 0.3f}},
			{"ZwQueryVirtualMemory", {"ZwQueryVirtualMemory", Severity::INFO, "Query memory information", 0.2f}},
			{"MmGetPhysicalAddress", {"MmGetPhysicalAddress", Severity::LOW, "Address translation (used by memory tools)", 0.3f}},
		};

		// APIs that are VERY RARE in legitimate drivers - more suspicious
		highRiskAPIs = {
			{"MmMapIoSpace", {"MmMapIoSpace", Severity::MEDIUM, "Direct physical memory mapping (rare in modern drivers)", 0.6f}},
			{"MmMapIoSpaceEx", {"MmMapIoSpaceEx", Severity::MEDIUM, "Extended physical memory mapping", 0.6f}},
			{"ZwProtectVirtualMemory", {"ZwProtectVirtualMemory", Severity::MEDIUM, "Change memory protection (used by some debuggers)", 0.5f}},
		};

		// Standard Windows driver APIs - not suspicious at all
		criticalAPIs = {
			{"IoCreateDevice", {"IoCreateDevice", Severity::INFO, "Standard driver initialization", 0.1f}},
			{"IoCreateSymbolicLink", {"IoCreateSymbolicLink", Severity::INFO, "Create device symbolic link", 0.1f}},
			{"IofCompleteRequest", {"IofCompleteRequest", Severity::INFO, "Complete I/O request", 0.1f}},
			{"ZwOpenFile", {"ZwOpenFile", Severity::INFO, "File operations", 0.1f}},
			{"ZwCreateFile", {"ZwCreateFile", Severity::INFO, "File operations", 0.1f}},
			{"RtlInitUnicodeString", {"RtlInitUnicodeString", Severity::INFO, "String handling", 0.1f}},
			{"ExAllocatePoolWithTag", {"ExAllocatePoolWithTag", Severity::INFO, "Memory allocation", 0.1f}},
			{"ExFreePoolWithTag", {"ExFreePoolWithTag", Severity::INFO, "Memory deallocation", 0.1f}},
		};
	}

	void SignatureDB::initializeStringSignatures() {
		// THESE ARE THE MAIN DETECTION VECTORS - anti-cheats scan for these strings
		stringSignatures = {
			// CRITICAL: Direct cheat terminology - GUARANTEED detection
			{"aimbot", Severity::CRITICAL, "Cheat functionality keyword - INSTANT DETECTION", false, 1.0f},
			{"wallhack", Severity::CRITICAL, "Cheat functionality keyword - INSTANT DETECTION", false, 1.0f},
			{"triggerbot", Severity::CRITICAL, "Cheat functionality keyword - INSTANT DETECTION", false, 1.0f},
			{"esp hack", Severity::CRITICAL, "Cheat functionality keyword - INSTANT DETECTION", false, 1.0f},
			{"kernel cheat", Severity::CRITICAL, "Cheat category keyword - INSTANT DETECTION", false, 1.0f},
			{"hwid spoofer", Severity::CRITICAL, "Cheat tool keyword - INSTANT DETECTION", false, 1.0f},
			{"game hack", Severity::CRITICAL, "Cheat category keyword - HIGH DETECTION", false, 0.9f},

			// HIGH: Cheat-related but context-dependent
			{"bypass", Severity::HIGH, "Anti-cheat bypass reference - LIKELY DETECTION", false, 0.8f},
			{"cheat engine", Severity::HIGH, "Cheat tool reference - LIKELY DETECTION", false, 0.9f},
			{"memory hack", Severity::HIGH, "Cheat technique - LIKELY DETECTION", false, 0.8f},
			{"esp", Severity::MEDIUM, "Could be cheat ESP or legitimate abbreviation", false, 0.4f},
			{"cheat", Severity::MEDIUM, "Generic term, context-dependent", false, 0.5f},

			// Game process names - INFORMATIONAL (not flagged alone, but suspicious in combination)
			{"csgo.exe", Severity::INFO, "Game process reference (not flagged alone)", false, 0.2f},
			{"r5apex.exe", Severity::INFO, "Game process reference (not flagged alone)", false, 0.2f},
			{"FortniteClient", Severity::INFO, "Game process reference (not flagged alone)", false, 0.2f},
			{"valorant", Severity::INFO, "Game process reference (not flagged alone)", false, 0.2f},
			{"VALORANT", Severity::INFO, "Game process reference (not flagged alone)", false, 0.2f},
			{"pubg", Severity::INFO, "Game process reference (not flagged alone)", false, 0.2f},
			{"warzone", Severity::INFO, "Game process reference (not flagged alone)", false, 0.2f},

			// Anti-cheat names - MEDIUM (suspicious but could be legitimate research/analysis)
			{"EasyAntiCheat", Severity::MEDIUM, "Anti-cheat reference (could be research or bypass)", false, 0.6f},
			{"BattlEye", Severity::MEDIUM, "Anti-cheat reference (could be research or bypass)", false, 0.6f},
			{"FACEIT", Severity::MEDIUM, "Anti-cheat reference (could be research or bypass)", false, 0.6f},
			{"Vanguard", Severity::MEDIUM, "Anti-cheat reference (could be research or bypass)", false, 0.6f},
			{"nProtect", Severity::MEDIUM, "Anti-cheat reference", false, 0.5f},
			{"GameGuard", Severity::MEDIUM, "Anti-cheat reference", false, 0.5f},
			{"XIGNCODE", Severity::MEDIUM, "Anti-cheat reference", false, 0.5f},

			// Packing/obfuscation - MEDIUM (anti-cheats may flag heavy obfuscation)
			{"Themida", Severity::MEDIUM, "Packer/protector (may raise suspicion)", false, 0.5f},
			{"VMProtect", Severity::MEDIUM, "Packer/protector (may raise suspicion)", false, 0.5f},
			{"UPX", Severity::LOW, "Common packer (less suspicious)", false, 0.3f},

			// Debug/development - INFORMATIONAL
			{"\\Debug\\", Severity::INFO, "Debug build path (not suspicious)", false, 0.1f},
			{".pdb", Severity::INFO, "Debug symbols reference", false, 0.1f},
			{"DriverEntry", Severity::INFO, "Standard driver function name", false, 0.1f},
		};
	}

	void SignatureDB::initializeSectionSignatures() {
		// Packed/suspicious section names - anti-cheats check for this
		sectionSignatures[".themida"] = {"Themida protected section", 0.6f};
		sectionSignatures[".vmp0"] = {"VMProtect section", 0.6f};
		sectionSignatures[".vmp1"] = {"VMProtect section", 0.6f};
		sectionSignatures[".vmp2"] = {"VMProtect section", 0.6f};
		sectionSignatures["UPX0"] = {"UPX packed section", 0.4f};
		sectionSignatures["UPX1"] = {"UPX packed section", 0.4f};
		sectionSignatures[".aspack"] = {"ASPack section", 0.5f};
		sectionSignatures[".cheat"] = {"Suspicious section name", 0.9f};
		sectionSignatures[".hack"] = {"Suspicious section name", 0.9f};
		sectionSignatures[".boom"] = {"Suspicious section name", 0.7f};
	}

	const APISignature* SignatureDB::getAPISignature(const std::string& apiName) const {
		// check all risk categories
		auto it = criticalAPIs.find(apiName);
		if (it != criticalAPIs.end()) return &it->second;

		it = highRiskAPIs.find(apiName);
		if (it != highRiskAPIs.end()) return &it->second;

		it = mediumRiskAPIs.find(apiName);
		if (it != mediumRiskAPIs.end()) return &it->second;

		return nullptr;
	}

	std::vector<StringSignature> SignatureDB::getMatchingStrings(const std::string& text) const {
		std::vector<StringSignature> matches;

		for (const auto& sig : stringSignatures) {
			size_t pos = 0;
			if (sig.caseSensitive) {
				pos = text.find(sig.pattern);
			}
			else {
				// case-insensitive search
				std::string lowerText = text;
				std::string lowerPattern = sig.pattern;
				std::transform(lowerText.begin(), lowerText.end(), lowerText.begin(), ::tolower);
				std::transform(lowerPattern.begin(), lowerPattern.end(), lowerPattern.begin(), ::tolower);
				pos = lowerText.find(lowerPattern);
			}

			if (pos != std::string::npos) {
				matches.push_back(sig);
			}
		}

		return matches;
	}

	const SectionSignature* SignatureDB::getSectionSignature(const std::string& sectionName) const {
		auto it = sectionSignatures.find(sectionName);
		if (it != sectionSignatures.end()) {
			return &it->second;
		}
		return nullptr;
	}

} // namespace Sentinel

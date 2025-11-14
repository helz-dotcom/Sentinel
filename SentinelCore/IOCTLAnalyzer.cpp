#include "IOCTLAnalyzer.h"
#include <Windows.h>
#include <unordered_set>
#include <sstream>
#include <iomanip>

namespace Sentinel {

	void IOCTLAnalyzer::analyze(const PEParser& parser, AnalysisResult& result) {
		if (!parser.isLoaded()) {
			return;
		}

		// scan READONLY data sections (.rdata, .data) where IOCTL constants are actually stored
		// DO NOT scan .text (executable code) - that causes massive false positives
		uint16_t sectionCount = parser.getSectionCount();
		for (uint16_t i = 0; i < sectionCount; i++) {
			auto section = parser.getSection(i);
			if (!section) continue;

			std::string sectionName(reinterpret_cast<const char*>(section->Name),
				strnlen(reinterpret_cast<const char*>(section->Name), IMAGE_SIZEOF_SHORT_NAME));

			// only scan readonly data sections
			bool isDataSection = (sectionName == ".rdata" || sectionName == ".data" || sectionName == ".rodata");
			bool isReadable = (section->Characteristics & IMAGE_SCN_MEM_READ);
			bool isExecutable = (section->Characteristics & IMAGE_SCN_MEM_EXECUTE);

			// skip if not a data section or if it's executable code
			if (!isDataSection || isExecutable) continue;

			uint32_t offset = parser.rvaToFileOffset(section->VirtualAddress);
			if (offset == 0 || offset >= parser.getSize()) continue;

			const byte* sectionData = parser.getData() + offset;
			size_t sectionSize = std::min<size_t>(section->SizeOfRawData, parser.getSize() - offset);

			scanForIOCTLPatterns(sectionData, sectionSize, offset, result);
		}
	}

	void IOCTLAnalyzer::scanForIOCTLPatterns(const byte* data, size_t size, uint32_t baseOffset, AnalysisResult& result) {
		std::unordered_set<uint32_t> foundIOCTLs;
		int methodNeitherCount = 0;
		int totalIOCTLCount = 0;

		// scan for potential IOCTL codes (aligned to 4 bytes)
		for (size_t i = 0; i + 4 <= size; i += 4) {
			uint32_t potential = *reinterpret_cast<const uint32_t*>(data + i);

			// check if this looks like a valid IOCTL code
			if (isIOCTLCode(potential) && foundIOCTLs.find(potential) == foundIOCTLs.end()) {
				foundIOCTLs.insert(potential);
				totalIOCTLCount++;

				uint32_t method = potential & 0x3;

				// METHOD_NEITHER is the only one worth flagging (security issue)
				if (method == METHOD_NEITHER) {
					methodNeitherCount++;

					// only report first 3 to avoid spam
					if (methodNeitherCount <= 3) {
						uint32_t deviceType = (potential >> 16) & 0xFFFF;
						uint32_t function = (potential >> 2) & 0xFFF;

						std::stringstream ss;
						ss << "0x" << std::hex << std::uppercase << potential;
						std::string ioctlStr = ss.str();

						result.addFinding(
							FindingCategory::IOCTL,
							Severity::LOW,
							"METHOD_NEITHER IOCTL: " + ioctlStr,
							"IOCTL uses METHOD_NEITHER buffering (not inherently malicious)",
							baseOffset + static_cast<uint32_t>(i),
							decodeIOCTL(potential),
							0.3f  // low confidence - IOCTL detection is imprecise
						);
					}
				}
			}
		}

		// summary if many METHOD_NEITHER found
		if (methodNeitherCount > 3) {
			result.addFinding(
				FindingCategory::IOCTL,
				Severity::INFO,
				"Multiple METHOD_NEITHER IOCTLs",
				std::to_string(methodNeitherCount) + " METHOD_NEITHER IOCTLs detected",
				0,
				"METHOD_NEITHER is used by many legitimate drivers (not a detection vector)",
				0.2f
			);
		}
	}

	bool IOCTLAnalyzer::isIOCTLCode(uint32_t code) {
		// improved heuristics to avoid misidentifying x64 opcodes as IOCTLs

		uint32_t deviceType = (code >> 16) & 0xFFFF;
		uint32_t function = (code >> 2) & 0xFFF;
		uint32_t method = code & 0x3;
		uint32_t access = (code >> 14) & 0x3;

		// filter out common x64 opcode patterns that get misidentified
		// 0x8D = lea (very common), 0x48 = REX.W prefix, 0x83 = add/sub, etc.
		byte byte0 = (code >> 0) & 0xFF;
		byte byte1 = (code >> 8) & 0xFF;
		byte byte2 = (code >> 16) & 0xFF;
		byte byte3 = (code >> 24) & 0xFF;

		// common x64 instruction prefixes and opcodes
		if (byte0 == 0x48 || byte0 == 0x8D || byte0 == 0x83 || byte0 == 0x89 ||
			byte1 == 0x48 || byte1 == 0x8D || byte1 == 0x83 || byte1 == 0x89 ||
			byte2 == 0x48 || byte2 == 0x8D || byte2 == 0x83 || byte2 == 0x89) {
			return false;  // likely x64 code, not IOCTL
		}

		// filter out obviously invalid codes
		if (deviceType == 0 || deviceType == 0xFFFF) return false;
		if (function == 0 || function > 0xFFF) return false;

		// valid IOCTLs typically use:
		// - FILE_DEVICE_UNKNOWN (0x22) for custom devices
		// - Custom device types in 0x8000-0x8FFF range
		// - Standard device types 0x01-0x50

		bool validDeviceType = false;

		// check for FILE_DEVICE_UNKNOWN (very common for custom drivers)
		if (deviceType == 0x22) {
			validDeviceType = true;
		}
		// standard Windows device types (0x01 - 0x50)
		else if (deviceType >= 0x01 && deviceType <= 0x50) {
			validDeviceType = true;
		}
		// custom device types (0x8000 - 0x8FFF is typical range)
		else if (deviceType >= 0x8000 && deviceType <= 0x8FFF) {
			validDeviceType = true;
		}

		// function codes should be in reasonable range (0x800-0x8FF is common for custom)
		bool validFunction = (function >= 0x800 && function <= 0x8FF) || (function >= 0x01 && function <= 0xFF);

		return validDeviceType && validFunction;
	}

	std::string IOCTLAnalyzer::decodeIOCTL(uint32_t code) {
		uint32_t deviceType = (code >> 16) & 0xFFFF;
		uint32_t function = (code >> 2) & 0xFFF;
		uint32_t method = code & 0x3;
		uint32_t access = (code >> 14) & 0x3;

		std::stringstream ss;
		ss << "DeviceType=0x" << std::hex << deviceType
			<< ", Function=0x" << function
			<< ", Method=";

		switch (method) {
		case METHOD_BUFFERED: ss << "BUFFERED"; break;
		case METHOD_IN_DIRECT: ss << "IN_DIRECT"; break;
		case METHOD_OUT_DIRECT: ss << "OUT_DIRECT"; break;
		case METHOD_NEITHER: ss << "NEITHER"; break;
		default: ss << "UNKNOWN"; break;
		}

		ss << ", Access=";
		switch (access) {
		case FILE_ANY_ACCESS: ss << "ANY"; break;
		case FILE_READ_ACCESS: ss << "READ"; break;
		case FILE_WRITE_ACCESS: ss << "WRITE"; break;
		default: ss << "UNKNOWN"; break;
		}

		return ss.str();
	}

} // namespace Sentinel

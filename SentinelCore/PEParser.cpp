#include "PEParser.h"
#include <fstream>
#include <algorithm>

namespace Sentinel {

	// maximum file size for driver analysis (100MB - legitimate drivers are typically < 10MB)
	constexpr size_t MAX_PE_FILE_SIZE = 100 * 1024 * 1024;

	PEParser::PEParser() : fileSize(0), is64(false) {}

	PEParser::~PEParser() {
		unload();
	}

	bool PEParser::load(const std::string& path) {
		unload();
		filePath = path;

		// open file
		std::ifstream file(path, std::ios::binary | std::ios::ate);
		if (!file) {
			setError("Failed to open file");
			return false;
		}

		// get file size
		fileSize = static_cast<size_t>(file.tellg());
		if (fileSize < sizeof(IMAGE_DOS_HEADER)) {
			setError("File too small to be a valid PE");
			return false;
		}

		if (fileSize > MAX_PE_FILE_SIZE) {
			setError("File too large (max 100MB) - possibly malformed or not a driver");
			return false;
		}

		// allocate and read entire file
		fileData = std::make_unique<byte[]>(fileSize);
		file.seekg(0, std::ios::beg);
		file.read(reinterpret_cast<char*>(fileData.get()), fileSize);
		file.close();

		if (!validateHeaders()) {
			unload();
			return false;
		}

		return true;
	}

	void PEParser::unload() {
		fileData.reset();
		fileSize = 0;
		filePath.clear();
		lastError.clear();
		is64 = false;
	}

	bool PEParser::validateHeaders() {
		auto dosHeader = getDosHeader();
		if (!dosHeader || dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
			setError("Invalid DOS signature");
			return false;
		}

		// check for integer overflow and valid range
		if (dosHeader->e_lfanew > fileSize ||
			dosHeader->e_lfanew > static_cast<LONG>(fileSize - sizeof(IMAGE_NT_HEADERS64))) {
			setError("Invalid PE header offset");
			return false;
		}

		// validate NT signature with bounds checking
		auto ntSignature = getSafePointer<dword>(dosHeader->e_lfanew);
		if (!ntSignature || *ntSignature != IMAGE_NT_SIGNATURE) {
			setError("Invalid NT signature");
			return false;
		}

		auto fileHeader = getFileHeader();
		if (!fileHeader) {
			setError("Invalid file header");
			return false;
		}

		// validate optional header size
		if (fileHeader->SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32)) {
			setError("Invalid optional header size");
			return false;
		}

		// determine architecture with bounds checking
		size_t magicOffset = dosHeader->e_lfanew + sizeof(dword) + sizeof(IMAGE_FILE_HEADER);
		auto magic = getSafePointer<word>(magicOffset);
		if (!magic) {
			setError("Cannot read optional header magic");
			return false;
		}

		if (*magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
			is64 = true;
		}
		else if (*magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
			is64 = false;
		}
		else {
			setError("Invalid optional header magic");
			return false;
		}

		// validate section table bounds
		uint16_t sectionCount = fileHeader->NumberOfSections;
		if (sectionCount > 96) { // PE spec allows max 96 sections
			setError("Too many sections (max 96)");
			return false;
		}

		size_t sectionTableOffset = magicOffset + fileHeader->SizeOfOptionalHeader;
		size_t sectionTableSize = sectionCount * sizeof(IMAGE_SECTION_HEADER);
		if (!isValidOffset(sectionTableOffset, sectionTableSize)) {
			setError("Section table extends beyond file");
			return false;
		}

		return true;
	}

	IMAGE_DOS_HEADER* PEParser::getDosHeader() const {
		if (!fileData || fileSize < sizeof(IMAGE_DOS_HEADER)) return nullptr;
		return reinterpret_cast<IMAGE_DOS_HEADER*>(fileData.get());
	}

	IMAGE_NT_HEADERS32* PEParser::getNtHeaders32() const {
		if (is64) return nullptr;
		auto dosHeader = getDosHeader();
		if (!dosHeader) return nullptr;
		if (!isValidOffset(dosHeader->e_lfanew, sizeof(IMAGE_NT_HEADERS32))) return nullptr;
		return reinterpret_cast<IMAGE_NT_HEADERS32*>(fileData.get() + dosHeader->e_lfanew);
	}

	IMAGE_NT_HEADERS64* PEParser::getNtHeaders64() const {
		if (!is64) return nullptr;
		auto dosHeader = getDosHeader();
		if (!dosHeader) return nullptr;
		if (!isValidOffset(dosHeader->e_lfanew, sizeof(IMAGE_NT_HEADERS64))) return nullptr;
		return reinterpret_cast<IMAGE_NT_HEADERS64*>(fileData.get() + dosHeader->e_lfanew);
	}

	IMAGE_FILE_HEADER* PEParser::getFileHeader() const {
		auto dosHeader = getDosHeader();
		if (!dosHeader) return nullptr;
		size_t offset = dosHeader->e_lfanew + sizeof(dword);
		if (!isValidOffset(offset, sizeof(IMAGE_FILE_HEADER))) return nullptr;
		return reinterpret_cast<IMAGE_FILE_HEADER*>(fileData.get() + offset);
	}

	IMAGE_OPTIONAL_HEADER32* PEParser::getOptionalHeader32() const {
		if (is64) return nullptr;
		auto ntHeaders = getNtHeaders32();
		return ntHeaders ? &ntHeaders->OptionalHeader : nullptr;
	}

	IMAGE_OPTIONAL_HEADER64* PEParser::getOptionalHeader64() const {
		if (!is64) return nullptr;
		auto ntHeaders = getNtHeaders64();
		return ntHeaders ? &ntHeaders->OptionalHeader : nullptr;
	}

	uint16_t PEParser::getSectionCount() const {
		auto fileHeader = getFileHeader();
		return fileHeader ? fileHeader->NumberOfSections : 0;
	}

	IMAGE_SECTION_HEADER* PEParser::getSection(uint16_t index) const {
		auto fileHeader = getFileHeader();
		if (!fileHeader || index >= fileHeader->NumberOfSections) return nullptr;

		auto dosHeader = getDosHeader();
		if (!dosHeader) return nullptr;

		// calculate section table offset with overflow checking
		size_t sectionTableOffset = dosHeader->e_lfanew + sizeof(dword) + sizeof(IMAGE_FILE_HEADER) + fileHeader->SizeOfOptionalHeader;
		size_t sectionOffset = sectionTableOffset + (static_cast<size_t>(index) * sizeof(IMAGE_SECTION_HEADER));

		// validate bounds
		if (!isValidOffset(sectionOffset, sizeof(IMAGE_SECTION_HEADER))) return nullptr;

		return reinterpret_cast<IMAGE_SECTION_HEADER*>(fileData.get() + sectionOffset);
	}

	IMAGE_SECTION_HEADER* PEParser::getSectionByRva(uint32_t rva) const {
		uint16_t sectionCount = getSectionCount();
		for (uint16_t i = 0; i < sectionCount; i++) {
			auto section = getSection(i);
			if (!section) continue;

			// check for integer overflow in section bounds calculation
			uint64_t sectionEnd = static_cast<uint64_t>(section->VirtualAddress) + section->Misc.VirtualSize;
			if (sectionEnd > UINT32_MAX) continue; // overflow, skip this section

			if (rva >= section->VirtualAddress && rva < static_cast<uint32_t>(sectionEnd)) {
				return section;
			}
		}
		return nullptr;
	}

	std::vector<SectionInfo> PEParser::getSections() const {
		std::vector<SectionInfo> sections;
		uint16_t count = getSectionCount();

		for (uint16_t i = 0; i < count; i++) {
			auto section = getSection(i);
			if (!section) continue;

			SectionInfo info;
			info.name = std::string(reinterpret_cast<const char*>(section->Name),
				strnlen(reinterpret_cast<const char*>(section->Name), IMAGE_SIZEOF_SHORT_NAME));
			info.virtualAddress = section->VirtualAddress;
			info.virtualSize = section->Misc.VirtualSize;
			info.rawSize = section->SizeOfRawData;
			info.characteristics = section->Characteristics;
			info.entropy = 0.0; // calculated later by SectionAnalyzer

			sections.push_back(info);
		}

		return sections;
	}

	IMAGE_DATA_DIRECTORY* PEParser::getDataDirectory(uint32_t index) const {
		if (is64) {
			auto optHeader = getOptionalHeader64();
			if (!optHeader || index >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES) return nullptr;
			return &optHeader->DataDirectory[index];
		}
		else {
			auto optHeader = getOptionalHeader32();
			if (!optHeader || index >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES) return nullptr;
			return &optHeader->DataDirectory[index];
		}
	}

	std::vector<ImportEntry> PEParser::getImports() const {
		std::vector<ImportEntry> imports;
		auto importDir = getDataDirectory(IMAGE_DIRECTORY_ENTRY_IMPORT);
		if (!importDir || importDir->VirtualAddress == 0 || importDir->Size == 0) {
			return imports;
		}

		auto importDesc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(rvaToPointer(importDir->VirtualAddress));
		if (!importDesc) return imports;

		while (importDesc->Name != 0) {
			const char* dllName = reinterpret_cast<const char*>(rvaToPointer(importDesc->Name));
			if (!dllName) break;

			// parse thunks
			auto thunk = is64 ?
				reinterpret_cast<IMAGE_THUNK_DATA64*>(rvaToPointer(importDesc->OriginalFirstThunk ? importDesc->OriginalFirstThunk : importDesc->FirstThunk)) :
				reinterpret_cast<IMAGE_THUNK_DATA64*>(rvaToPointer(importDesc->OriginalFirstThunk ? importDesc->OriginalFirstThunk : importDesc->FirstThunk));

			if (!thunk) {
				importDesc++;
				continue;
			}

			while (is64 ? reinterpret_cast<IMAGE_THUNK_DATA64*>(thunk)->u1.AddressOfData : reinterpret_cast<IMAGE_THUNK_DATA32*>(thunk)->u1.AddressOfData) {
				ImportEntry entry;
				entry.dllName = dllName;
				entry.rva = importDesc->FirstThunk;

				qword addressOfData = is64 ?
					reinterpret_cast<IMAGE_THUNK_DATA64*>(thunk)->u1.AddressOfData :
					reinterpret_cast<IMAGE_THUNK_DATA32*>(thunk)->u1.AddressOfData;

				// check if import by ordinal
				qword ordinalFlag = is64 ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
				if (addressOfData & ordinalFlag) {
					entry.functionName = "Ordinal#" + std::to_string(addressOfData & 0xFFFF);
				}
				else {
					auto importByName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(rvaToPointer(static_cast<uint32_t>(addressOfData)));
					if (importByName) {
						entry.functionName = reinterpret_cast<const char*>(importByName->Name);
					}
				}

				imports.push_back(entry);
				thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(reinterpret_cast<byte*>(thunk) + (is64 ? sizeof(IMAGE_THUNK_DATA64) : sizeof(IMAGE_THUNK_DATA32)));
			}

			importDesc++;
		}

		return imports;
	}

	std::vector<ExportEntry> PEParser::getExports() const {
		std::vector<ExportEntry> exports;
		auto exportDir = getDataDirectory(IMAGE_DIRECTORY_ENTRY_EXPORT);
		if (!exportDir || exportDir->VirtualAddress == 0 || exportDir->Size == 0) {
			return exports;
		}

		auto exportTable = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(rvaToPointer(exportDir->VirtualAddress));
		if (!exportTable) return exports;

		auto functions = reinterpret_cast<dword*>(rvaToPointer(exportTable->AddressOfFunctions));
		auto names = reinterpret_cast<dword*>(rvaToPointer(exportTable->AddressOfNames));
		auto ordinals = reinterpret_cast<word*>(rvaToPointer(exportTable->AddressOfNameOrdinals));

		if (!functions) return exports;

		// exports with names
		if (names && ordinals) {
			for (dword i = 0; i < exportTable->NumberOfNames; i++) {
				ExportEntry entry;
				const char* name = reinterpret_cast<const char*>(rvaToPointer(names[i]));
				if (name) {
					entry.functionName = name;
					entry.ordinal = ordinals[i];
					entry.rva = functions[ordinals[i]];
					exports.push_back(entry);
				}
			}
		}

		return exports;
	}

	uint32_t PEParser::rvaToFileOffset(uint32_t rva) const {
		auto section = getSectionByRva(rva);
		if (!section) return 0;

		// check for potential overflow in offset calculation
		uint32_t delta = rva - section->VirtualAddress;
		uint64_t fileOffset = static_cast<uint64_t>(section->PointerToRawData) + delta;

		// validate result fits in uint32_t and is within file bounds
		if (fileOffset > UINT32_MAX || fileOffset >= fileSize) return 0;

		// validate section raw data is within file bounds
		if (section->PointerToRawData >= fileSize) return 0;
		if (static_cast<uint64_t>(section->PointerToRawData) + section->SizeOfRawData > fileSize) return 0;

		return static_cast<uint32_t>(fileOffset);
	}

	void* PEParser::rvaToPointer(uint32_t rva) const {
		if (!isValidRva(rva)) return nullptr;
		uint32_t offset = rvaToFileOffset(rva);
		if (offset == 0 || offset >= fileSize) return nullptr;
		return fileData.get() + offset;
	}

	bool PEParser::isValidRva(uint32_t rva) const {
		return getSectionByRva(rva) != nullptr;
	}

	void PEParser::setError(const std::string& error) {
		lastError = error;
	}

	bool PEParser::isValidPointer(const void* ptr, size_t size) const {
		if (!fileData || !ptr || size == 0) return false;

		const byte* bytePtr = reinterpret_cast<const byte*>(ptr);
		const byte* fileStart = fileData.get();
		const byte* fileEnd = fileStart + fileSize;

		// check pointer is within file bounds
		if (bytePtr < fileStart || bytePtr >= fileEnd) return false;

		// check size doesn't overflow
		if (size > fileSize) return false;

		// check range doesn't extend beyond file
		if (bytePtr + size > fileEnd) return false;
		if (bytePtr + size < bytePtr) return false; // overflow check

		return true;
	}

	bool PEParser::isValidOffset(size_t offset, size_t size) const {
		if (!fileData || size == 0) return false;

		// check for overflow
		if (offset > fileSize) return false;
		if (size > fileSize) return false;
		if (offset + size > fileSize) return false;
		if (offset + size < offset) return false; // overflow check

		return true;
	}

} // namespace Sentinel

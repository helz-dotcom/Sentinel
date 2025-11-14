#pragma once

#include "Types.h"
#include <Windows.h>
#include <memory>
#include <vector>
#include <string>
#include <optional>

namespace Sentinel {

	class PEParser {
	public:
		PEParser();
		~PEParser();

		// non-copyable but movable
		PEParser(const PEParser&) = delete;
		PEParser& operator=(const PEParser&) = delete;
		PEParser(PEParser&&) noexcept = default;
		PEParser& operator=(PEParser&&) noexcept = default;

		bool load(const std::string& filePath);
		void unload();

		bool isLoaded() const { return fileData != nullptr; }
		bool is64Bit() const { return is64; }
		const std::string& getFilePath() const { return filePath; }
		std::string getLastError() const { return lastError; }

		// header access
		IMAGE_DOS_HEADER* getDosHeader() const;
		IMAGE_NT_HEADERS32* getNtHeaders32() const;
		IMAGE_NT_HEADERS64* getNtHeaders64() const;
		IMAGE_FILE_HEADER* getFileHeader() const;
		IMAGE_OPTIONAL_HEADER32* getOptionalHeader32() const;
		IMAGE_OPTIONAL_HEADER64* getOptionalHeader64() const;

		// section access
		uint16_t getSectionCount() const;
		IMAGE_SECTION_HEADER* getSection(uint16_t index) const;
		IMAGE_SECTION_HEADER* getSectionByRva(uint32_t rva) const;
		std::vector<SectionInfo> getSections() const;

		// data directory access
		IMAGE_DATA_DIRECTORY* getDataDirectory(uint32_t index) const;

		// import/export parsing
		std::vector<ImportEntry> getImports() const;
		std::vector<ExportEntry> getExports() const;

		// utility functions
		uint32_t rvaToFileOffset(uint32_t rva) const;
		void* rvaToPointer(uint32_t rva) const;
		bool isValidRva(uint32_t rva) const;

		// raw data access
		const byte* getData() const { return fileData.get(); }
		size_t getSize() const { return fileSize; }

	private:
		std::unique_ptr<byte[]> fileData;
		size_t fileSize;
		std::string filePath;
		std::string lastError;
		bool is64;

		bool validateHeaders();
		void setError(const std::string& error);

		// bounds checking helpers
		bool isValidPointer(const void* ptr, size_t size) const;
		bool isValidOffset(size_t offset, size_t size) const;
		template<typename T>
		const T* getSafePointer(size_t offset) const {
			if (!isValidOffset(offset, sizeof(T))) return nullptr;
			return reinterpret_cast<const T*>(fileData.get() + offset);
		}
	};

} // namespace Sentinel

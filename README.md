# Sentinel

**Sentinel** is a next-generation driver analysis tool engineered for security researchers, cheat developers, and Windows kernel engineers who need deep, actionable insights into the detection vectors and vulnerabilities present within Windows kernel drivers (.sys files).

## Overview

Designed as a lightweight, fast console application, Sentinel sharply inspects and reports on a wide range of driver artifacts including:

- Digital signature validation (unsigned/invalid certificates)
- **String signature detection** (primary detection vector for cheat code)
- Section entropy analysis (packing/encryption detection)
- Export table analysis (suspicious function names)
- Driver entry point structure analysis
- IOCTL handler pattern detection
- API import enumeration (informational)

## Features

### Core Analysis Capabilities

#### 1. **PE Parsing & Validation**
- Robust parsing of both x86 and x64 kernel drivers
- DOS/NT header validation
- Section table enumeration
- Import/export table parsing
- Data directory access
- RVA to file offset conversion with bounds checking

#### 2. **Certificate Validation** (Phase 1 - Highest Priority)
- Digital signature verification using WinTrust API
- Certificate chain validation
- Test/self-signed certificate detection
- Signer name extraction
- Unsigned driver detection (CRITICAL severity)
- Invalid signature detection (CRITICAL severity)

#### 3. **String Analysis** (Primary Detection Vector)
- ASCII and Unicode (UTF-16 LE) string extraction
- **Cheat framework strings** (CRITICAL severity): aimbot, wallhack, triggerbot, esp hack, kernel cheat
- Anti-cheat name detection (MEDIUM severity): EasyAntiCheat, BattlEye, FACEIT, Vanguard
- Game process references (INFO severity)
- Bypass/manipulation indicators (HIGH severity)
- Deduplication and confidence-based scoring

#### 4. **Section Analysis**
- **Shannon entropy calculation** per section
- Detects packing/encryption (entropy > 7.0 = MEDIUM severity, > 6.5 = LOW severity)
- Suspicious section names (.themida, .vmp, UPX, .cheat, .hack, .boom)
- **RWX sections** (HIGH severity, 0.7 confidence)
- Executable non-code sections (LOW severity)

#### 5. **Export Analysis**
- Suspicious export name pattern matching
- Read/write primitive identification (MEDIUM severity)
- Memory manipulation function detection
- Bypass/injection/hook pattern detection

#### 6. **Driver Entry Point Analysis**
- Entry point existence validation
- Entry point prologue pattern analysis (6 standard x64 patterns)
- IoCreateDevice detection in entry point
- IoCreateSymbolicLink detection
- MajorFunction array setup detection
- Non-standard entry point detection (HIGH severity)

#### 7. **Import Analysis**
- Kernel API enumeration and categorization
- API signatures matched against database
- Note: API imports alone are NOT flagged as detection vectors (anti-cheats rarely flag based on imports)
- Confidence-based severity assessment

#### 8. **IOCTL Analysis**
- Pattern matching for IOCTL control codes in data sections
- METHOD_NEITHER detection (LOW severity - informational only)
- Device type, function code, method, and access decoding
- Heuristic filtering to avoid false positives from x64 opcodes

## Architecture

Sentinel uses a modular design with two main components:

### SentinelCore (Static Library)
Contains all analysis logic:
- `PEParser` - PE file parsing engine
- `CertValidator` - Digital signature validation (Phase 1)
- `ImportAnalyzer` - Import table analysis (Phase 2)
- `ExportAnalyzer` - Export table analysis (Phase 2)
- `SectionAnalyzer` - Section entropy & characteristics (Phase 2)
- `StringAnalyzer` - String extraction & matching (Phase 3)
- `IOCTLAnalyzer` - IOCTL pattern detection (Phase 3)
- `DriverEntryAnalyzer` - Entry point analysis (Phase 4)
- `SignatureDB` - Embedded detection signatures
- `AnalysisEngine` - Orchestrates all analyzers

**Note:** `HookAnalyzer` and `PatternMatcher` are implemented but not currently invoked by the analysis engine.

### Sentinel (Console Application)
User-facing CLI tool:
- `CLI` - Command-line argument parsing
- `Console` - Colorized terminal output
- `main` - Application entry point

## Usage

### Basic Usage

```cmd
Sentinel.exe driver.sys
```

### Command-Line Options

```
Sentinel.exe <driver.sys> [options]

OPTIONS:
  -h, --help            Show help message
  -v, --verbose         Enable verbose output (shows all findings, not just CRITICAL/HIGH)
  --version             Show version information
  --ignore-signature    Skip certificate validation (useful for unsigned test drivers)

EXAMPLES:
  Sentinel.exe mydriver.sys
  Sentinel.exe C:\Drivers\test.sys --verbose
  Sentinel.exe unsigned_test.sys --ignore-signature
```

### Exit Codes

Sentinel returns different exit codes based on the analysis risk level:

- `0` - LOW risk (confidence-weighted score 0-25)
- `1` - MEDIUM risk (confidence-weighted score 26-75)
- `2` - HIGH risk (confidence-weighted score 76-150)
- `3` - CRITICAL risk (confidence-weighted score 151+)

## Risk Scoring System

Sentinel uses a **confidence-weighted scoring system** where each finding's score is calculated as:

**Finding Score** = Base Severity × Confidence (0.0-1.0)

| Severity  | Base Score | Description                                    |
|-----------|------------|------------------------------------------------|
| CRITICAL  | 100        | Extremely dangerous/obvious detection vectors  |
| HIGH      | 50         | Highly suspicious patterns                     |
| MEDIUM    | 25         | Potentially suspicious, context-dependent      |
| LOW       | 10         | Minor concerns or informational                |
| INFO      | 0          | Informational only (not counted in score)      |

**Total Risk Score** = Sum of all confidence-weighted finding scores

### Risk Level Interpretation

| Total Score | Risk Level | Interpretation                                        |
|-------------|------------|-------------------------------------------------------|
| 0-25        | LOW        | Unlikely to be detected by anti-cheat systems         |
| 26-75       | MEDIUM     | May be detected with deep scans or heuristic analysis |
| 76-150      | HIGH       | Likely to be detected by modern anti-cheat systems    |
| 151+        | CRITICAL   | Certain detection - contains obvious cheat signatures |

## Detection Signatures

### Primary Detection Vector: String Signatures

**CRITICAL Severity (Base: 100 × Confidence 0.9-1.0):**
- `aimbot`, `wallhack`, `triggerbot`, `esp hack`, `kernel cheat`, `hwid spoofer`

**HIGH Severity (Base: 50 × Confidence 0.8-0.9):**
- `bypass`, `cheat engine`, `memory hack`

**MEDIUM Severity (Base: 25 × Confidence 0.4-0.6):**
- `esp`, `cheat`, `EasyAntiCheat`, `BattlEye`, `FACEIT`, `Vanguard`
- Packer names: `Themida`, `VMProtect`

**INFO Severity (Base: 0 × Confidence 0.2):**
- Game process references: `csgo.exe`, `r5apex.exe`, `FortniteClient`, `valorant`, `pubg`, `warzone`

### Secondary Detection Vectors

**Certificate Status:**
- Unsigned driver: CRITICAL (100 × 1.0)
- Invalid signature: CRITICAL (100 × 1.0)
- Untrusted signer: HIGH (50 × 0.8)
- Test/development cert: HIGH (50 × 0.7)

**Section Characteristics:**
- RWX sections: HIGH (50 × 0.7)
- High entropy (>7.0): MEDIUM (25 × 0.6)
- Elevated entropy (>6.5): LOW (10 × 0.3)
- Suspicious section names (.themida, .vmp, .cheat): MEDIUM (25 × 0.4-0.9)

**Export Patterns:**
- Read/write/copy primitives: MEDIUM (25 × 0.5-0.7)
- Hook/bypass/inject patterns: MEDIUM (25 × 0.6-0.8)

**Driver Entry Point:**
- Non-standard entry point: HIGH (50 × 0.6)
- Missing entry point: CRITICAL (100 × 1.0)

**API Imports (Informational Only):**
> **Note:** Modern anti-cheat systems rarely flag drivers based solely on API imports, as legitimate drivers use the same APIs. These are tracked but scored low:
- Physical memory mapping APIs: MEDIUM (25 × 0.5-0.6)
- Memory manipulation APIs: LOW (10 × 0.2-0.4)
- Process/thread APIs: INFO/LOW (0-10 × 0.1-0.3)
- Standard device APIs: INFO (0 × 0.1)

## Detection Philosophy

Sentinel's scoring system is based on **real-world anti-cheat detection behavior**, not theoretical risk:

### Why String Signatures Are Primary

Modern anti-cheat systems perform **string scanning** as their primary static detection method because:
1. **Unique identifiers** - Strings like "aimbot" or "wallhack" are unambiguous indicators
2. **Developer mistakes** - Cheat developers often leave debug strings, function names, or comments in compiled binaries
3. **Low false positive rate** - Legitimate drivers don't contain cheat-related keywords
4. **Fast and effective** - String scanning is computationally cheap and catches most amateur cheats

**One cheat string can trigger immediate detection**, regardless of how clean the rest of the driver appears.

### Why API Imports Are Low Priority

Sentinel rates API imports as **INFO or LOW severity** because:
1. **Legitimate drivers use the same APIs** - `MmMapIoSpace`, `ZwReadVirtualMemory`, etc. are used by thousands of signed, legitimate drivers
2. **Anti-cheats can't blanket-ban APIs** - Doing so would block legitimate software (antivirus, monitoring tools, etc.)
3. **Context matters** - The APIs themselves aren't malicious; it's how they're used at runtime
4. **Behavioral detection instead** - Modern anti-cheats monitor API usage at runtime through kernel callbacks, not static imports

**Important:** If a driver imports dangerous APIs AND contains cheat strings, the risk score compounds appropriately.

### Certificate Validation Priority

Digital signatures are checked **first** (Phase 1) because:
1. **Windows enforces driver signing** on modern systems (Driver Signature Enforcement)
2. **Unsigned drivers trigger immediate flags** in anti-cheat telemetry
3. **Valid certificates are expensive** - Obtaining a code-signing cert requires validation, making it a barrier for casual cheat developers
4. **Revocation is permanent** - Once a cert is burned, it can't be used again

An unsigned driver attempting to load on a protected system will be blocked before any analysis even occurs.

## Building

### Requirements
- Visual Studio 2022
- Windows SDK 10.0
- C++20 compiler support

### Build Instructions

1. Open `Sentinel.slnx` in Visual Studio 2022
2. Select configuration (Debug/Release)
3. Select platform (x86/x64)
4. Build Solution (Ctrl+Shift+B)

Output:
- `Sentinel.exe` - Main executable
- `SentinelCore.lib` - Analysis library

### Dependencies
- Windows SDK (PE structures, WinTrust API)
- `wintrust.lib` - Certificate validation
- `crypt32.lib` - Certificate handling

## Technical Details

### PE Format Support
- **x86 (32-bit)** drivers
- **x64 (64-bit)** drivers
- Both formats fully supported with architecture auto-detection

### String Extraction
- **ASCII** strings (min length: 4 characters)
- **Unicode** (UTF-16 LE) strings
- Deduplication and pattern matching

### Entropy Calculation
- **Shannon entropy** algorithm
- Calculated per-section
- Threshold: > 7.0 indicates packing/encryption

### Finding Categories
- **STRING** - String signature matches (primary detection vector)
- **CERTIFICATE** - Digital signature validation results
- **SECTION** - Section characteristics, entropy, names
- **EXPORT** - Suspicious exported function names
- **METADATA** - Driver entry point and structure analysis
- **IMPORT** - API import enumeration (informational)
- **IOCTL** - IOCTL code pattern detection
- **PATTERN** - Byte-level patterns (reserved for future use)

## Output Format

Sentinel provides colorized console output with:

```
╔═══════════════════════════════════════════════════════════════════════════╗
║ SENTINEL - Driver Analysis Report                                         ║
╚═══════════════════════════════════════════════════════════════════════════╝

▌ File Information
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  File: C:\path\to\driver.sys

▌ Detection Risk Assessment
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Risk Level: HIGH (Confidence-Weighted Score: 125.5)

  This driver is LIKELY TO BE DETECTED by modern anti-cheat systems.
  String signatures indicate potential cheat functionality.

▌ Summary by Severity
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  CRITICAL: 2    HIGH: 3    MEDIUM: 5    LOW: 4    INFO: 6

▌ Summary by Category
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  STRING: 8    SECTION: 4    EXPORT: 3    CERTIFICATE: 1    METADATA: 4

▌ Detailed Findings (Showing CRITICAL & HIGH only - use --verbose for all)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
[1] [CRITICAL] [STRING] Score: 90.0
  ▸ Cheat Keyword Detected: "aimbot"
    String-based detection is the PRIMARY anti-cheat detection vector.
    Details: Offset: 0x5A20

[2] [CRITICAL] [CERTIFICATE] Score: 100.0
  ▸ Unsigned Driver
    Modern anti-cheats require valid code signing certificates.
    This driver will be flagged immediately.

[3] [HIGH] [SECTION] Score: 35.0
  ▸ RWX Section Detected: .text
    Section has both WRITE and EXECUTE permissions - extremely suspicious.
    This indicates runtime code modification capabilities.
    Details: Characteristics: 0xE0000020
```

### Output Modes

**Default Mode:** Shows only CRITICAL and HIGH severity findings (first 10)
- Focuses on the most important detection vectors
- Suitable for quick analysis and red flag identification

**Verbose Mode (`--verbose`):** Shows all findings sorted by severity
- Complete analysis report with all INFO, LOW, MEDIUM, HIGH, and CRITICAL findings
- Useful for comprehensive driver profiling and research

### Analysis Phases

Sentinel executes analyzers in prioritized phases:

1. **Phase 1: Certificate Validation** - Anti-cheats check signatures first
2. **Phase 2: PE Structure** - Imports, exports, sections
3. **Phase 3: Content Analysis** - String signatures (primary detection), IOCTL patterns
4. **Phase 4: Metadata** - Driver entry point structure

## Use Cases

### Security Research
- Analyze proprietary kernel drivers for vulnerabilities
- Identify anti-cheat detection vectors before deployment
- Assess driver risk profiles
- Find obfuscation techniques

### Reverse Engineering
- Quick driver profiling
- Import/export enumeration
- String dump and analysis
- Section characteristics review

## Limitations

- **Static analysis only** - No dynamic execution, runtime monitoring, or behavioral analysis
- **Heuristic-based** - May produce false positives, especially with packed/obfuscated legitimate drivers
- **Signature-dependent** - Detection relies on known patterns; novel obfuscation techniques may evade analysis
- **No runtime context** - Can't determine if dangerous APIs are actually used maliciously or legitimately
- **String obfuscation** - Encrypted or encoded strings won't be detected without additional pattern matching
- **Windows-only** - Designed exclusively for Windows kernel drivers (.sys files)
- **Limited disassembly** - Basic pattern matching only; no full control flow or data flow analysis
- **Partial implementation** - HookAnalyzer and PatternMatcher exist but are not currently active

## Future Enhancements

Potential improvements for future versions:

### Currently Implemented But Inactive
- [ ] **HookAnalyzer integration** - Inline hook detection, IAT hooks, SSDT hooks (code exists but not called)
- [ ] **PatternMatcher integration** - Byte-level assembly pattern scanning (code exists but not called)

### Planned Features
- [ ] Control flow graph analysis
- [ ] Disassembly integration (Capstone or similar)
- [ ] JSON/XML output formats for automation
- [ ] External signature database support (JSON/YAML)
- [ ] GUI frontend
- [ ] Batch analysis mode (scan multiple drivers)
- [ ] Comparison/diff mode (compare two drivers)
- [ ] Plugin architecture for custom analyzers
- [ ] Machine learning-based anomaly detection
- [ ] API call graph analysis
- [ ] Memory pool tag analysis
- [ ] Relocation table analysis

## Credits

Developed for security researchers and Windows kernel engineers.

Built with:
- C++20
- Windows SDK
- WinTrust API
- Visual Studio 2022

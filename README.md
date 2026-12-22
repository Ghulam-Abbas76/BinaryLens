# BinaryLens

BinaryLens analyzes Windows (PE) and Linux (ELF) programs without running them.
It shows what a file contains, how it is protected, and what a person should review.

![BinaryLens dashboard overview](docs/screenshots/overview.png)

## Features

- **Upload and identification:** file type checks, SHA-256, and header details.
- **Static analysis:** strings, imported functions, sections, and entropy.
- **Reverse engineering:** disassembly with Capstone; functions and pseudocode with Ghidra (optional).
- **Security protections:** ASLR, DEP/NX, CFG, PIE, RELRO, stack canaries, and more.
- **Vulnerability intelligence:** rule-based findings with evidence, confidence, and advice.
- **Threat intelligence (optional):** looks up the file's hash on VirusTotal to show how security engines rate it. The file is never uploaded.
- **Dashboard:** search, filters, and a layout that also works on phones.
- **PDF report:** results in plain language with the technical evidence.

Findings are signs that need manual review. They do not prove that a program can be attacked,
and "no findings" does not prove that a file is safe.

> **Run BinaryLens only on your own computer.** It has no login, and it reads
> untrusted files in the server process.

## Screenshots

All screenshots show the harmless test program `tests/fixtures/mg_strip.exe`.

| Upload | Static analysis |
|---|---|
| ![Upload](docs/screenshots/upload.png) | ![Static analysis](docs/screenshots/static-analysis.png) |
| **Pseudocode from Ghidra** | **Disassembly** |
| ![Pseudocode](docs/screenshots/pseudocode.png) | ![Disassembly](docs/screenshots/disassembly.png) |
| **Security protections** | **Vulnerability findings** |
| ![Security protections](docs/screenshots/protections.png) | ![Vulnerability findings](docs/screenshots/findings.png) |

**PDF report**

![First pages of the PDF report](docs/screenshots/report.png)

**Phone layout**

<img src="docs/screenshots/mobile.png" alt="Phone layout" width="280">

Full example reports: [Windows program](sample_reports/BinaryLens_PE_example.pdf) and
[Linux program](sample_reports/BinaryLens_ELF_example.pdf).

## Setup

From the project directory, create and activate a virtual environment:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install the dependencies:

```powershell
python -m pip install -r requirements.txt
```

## Run the application

```powershell
uvicorn app.main:app --reload
```

The API is available at <http://127.0.0.1:8000>. Interactive API documentation
is at <http://127.0.0.1:8000/docs>, the health endpoint is
<http://127.0.0.1:8000/health>, and the upload endpoint is
`POST /upload` using multipart form field `file`.

Uploads are limited to 25 MB and must have a supported extension (`.exe`,
`.dll`, `.sys`, or `.elf`) that matches a valid PE or ELF header. Valid samples
are stored under generated UUID filenames in `samples/`; uploaded files are
never executed.

Successful `POST /upload` responses include the SHA256 digest, actual file size,
original filename for display, detected format, architecture, and format-specific
header fields. The original filename is metadata only; it is never used as a
storage path.

Example PE response:

```json
{
  "sample_id": "d85f4357-28a5-4bdd-8d55-3d9bff2c7af1",
  "stored_filename": "d85f4357-28a5-4bdd-8d55-3d9bff2c7af1.exe",
  "original_filename": "sample.exe",
  "size_bytes": 1024,
  "sha256": "<64-character lowercase SHA256 digest>",
  "detected_format": "PE",
  "architecture": "x86",
  "pe_header": {
    "signature": "PE",
    "offset": 128,
    "machine_type": {
      "name": "I386",
      "code": 332
    },
    "number_of_sections": 1,
    "timestamp": 0,
    "pointer_to_symbol_table": 0,
    "number_of_symbols": 0,
    "size_of_optional_header": 224,
    "characteristics": 258,
    "optional_header_magic": "PE32"
  }
}
```

Example ELF response:

```json
{
  "sample_id": "650a36bb-1c88-4458-bf3a-a65b8688362b",
  "stored_filename": "650a36bb-1c88-4458-bf3a-a65b8688362b.elf",
  "original_filename": "program.elf",
  "size_bytes": 4096,
  "sha256": "<64-character lowercase SHA256 digest>",
  "detected_format": "ELF",
  "architecture": "64-bit",
  "elf_header": {
    "architecture_class": "ELF64",
    "endianness": "little",
    "elf_version": 1,
    "identification_version": 1,
    "os_abi": "System V",
    "os_abi_code": 0
  }
}
```

`sha256` is calculated from the stored file contents. For PE files, `machine_type`
contains the recognized machine name and numeric code, while `architecture`
provides a readable architecture label. The PE header fields expose selected
COFF and optional-header information. For ELF files, `architecture_class`,
`endianness`, version fields, and OS ABI name/code come from the ELF headers.
Unsupported machine or OS ABI identifiers retain their numeric code and are
reported with an unknown readable label.

## Static analysis

`POST /samples/{sample_id}/analysis` accepts only a canonical UUID and resolves
the matching PE/ELF file inside the existing `samples/` directory. The request
never accepts a filesystem path. The endpoint runs all four independent
analyzers and returns a structured report with overall status `completed`,
`partial`, or `failed`, plus one result under each analyzer name. Analyzer
statuses identify `ok`, `empty`, `partial`, `failed`, or `unsupported` results.
Errors include safe codes and messages; parser exception details and filesystem
paths are kept in server logs rather than returned to clients.

Supported formats are PE (`.exe`, `.dll`, `.sys`) and ELF (`.elf`), as identified
by the existing upload module. Samples must be stored using the upload flow and
are limited to 25 MB.

Strings extraction scans bounded chunks for printable ASCII and ASCII-range
UTF-16LE text, reports offsets and lengths, deduplicates repeated observations,
and caps both the number and returned text size. When the cap of 4,000 strings is
reached, up to a quarter of it is kept for UTF-16LE text. These results are observations,
not vulnerability, secret, or malware classifications. Imported-functions
analysis uses `pefile` to inspect PE normal and delay imports, and `pyelftools`
to inspect undefined ELF dynamic symbols and their relocations. ELF dependency
libraries are reported separately because a symbol cannot always be attributed
reliably to one library from the available metadata. Import records are bounded,
to 10,000 results and 50,000 scanned table/relocation entries; long names are
clipped and marked. Malformed parser inputs are reported explicitly, and
unexpected parser failures are surfaced as per-analyzer failures.

Section analysis reports PE virtual/raw sizes, characteristics, and read/write/
execute flags. For ELF it reports section types, addresses, sizes, flags, and
permissions inferred from a containing load segment when possible; ELF section
headers do not directly encode read permission. Writable-and-executable sections
are informational indicators only. Section results are capped at 4,096 entries
and long section names are bounded.

Entropy analysis calculates Shannon entropy for each file-backed section from
its available section bytes, on a documented 0-to-8 bits-per-byte scale.
Analysis is bounded to at most 4,096 sections and 25 MB of total section data
per request; oversized result sets are marked partial/truncated. Empty section
data has a score of 0.0. High entropy may be associated with compression,
encryption, or packing, but is not proof of malware.

Example response shape:

```json
{
  "sample_id": "d85f4357-28a5-4bdd-8d55-3d9bff2c7af1",
  "file_format": "PE",
  "status": "completed",
  "results": {
    "strings": {
      "status": "ok",
      "count": 1,
      "strings": [
        {
          "text": "example",
          "offset": 128,
          "encoding": "ASCII",
          "length": 7,
          "truncated": false
        }
      ]
    },
    "imported_functions": {
      "status": "empty",
      "parser_status": "no_imports",
      "imports": [],
      "shared_libraries": []
    },
    "sections": {
      "status": "ok",
      "count": 1,
      "sections": [
        {
          "name": ".text",
          "virtual_address": 4096,
          "virtual_size": 512,
          "raw_size": 512,
          "characteristics": 1610612768,
          "permissions": {
            "read": true,
            "write": false,
            "execute": true
          },
          "indicators": []
        }
      ]
    },
    "entropy": {
      "status": "ok",
      "scale": "0-8 bits per byte",
      "count": 1,
      "sections": [
        {
          "name": ".text",
          "status": "ok",
          "analyzed_bytes": 512,
          "entropy_bits_per_byte": 5.2,
          "truncated": false
        }
      ]
    }
  },
  "unimplemented_analyzers": []
}
```

No sample is executed. No imported API, section characteristic, string, or
entropy score is automatically classified as a confirmed vulnerability, secret,
or malware indicator.

## Reverse engineering

Module 3 is isolated in `app/reverse_engineering/` and is exposed through
`POST /samples/{sample_id}/reverse-engineering`. The endpoint accepts only a
canonical sample UUID and uses the existing confined sample resolver; it never
accepts a filesystem path. Existing upload and static-analysis endpoints are
unchanged.

Capstone disassembles executable PE and ELF sections for x86 (32-bit) and
x86-64 (64-bit). Other architectures are identified from their headers but
reported as unsupported for Capstone rather than decoded using a guessed mode.
Each instruction includes its address, mnemonic, operands, and bytes encoded as
hex. By default, one request processes at most 25,000 instructions and 8 MiB of
section data. Override those limits with:

```powershell
$env:BINARYLENS_RE_MAX_INSTRUCTIONS = "25000"
$env:BINARYLENS_RE_MAX_BYTES = "8388608"
```

Function evidence is labeled explicitly. PE exports and defined ELF `STT_FUNC`
symbols are `symbol_derived`; Ghidra-recognized functions are `confirmed`.
Executable sections without function metadata are returned separately as
`heuristic_code_region` records and are not represented as confirmed functions.
Known symbol sizes and disassembly instruction counts are included only when
available. Ghidra records also carry `identification`: `symbol_name` (the name is
stored in the file), `tool_detected` (Ghidra found the function itself), or
`import_stub` (a stub that forwards to an imported function). Placeholders that
Ghidra creates for external symbols are not in the file and are left out.

Addresses from Ghidra match the addresses in the file and in the disassembly,
including for ELF images linked at address 0. PE sections are disassembled up to
their virtual size, so alignment padding is not shown as code.

### Optional Ghidra setup

Ghidra is an external application and is not installed by `pip`. On this
Windows setup, BinaryLens automatically checks `D:\Tools\ghidra` for
`support\analyzeHeadless.bat`. You can override that location with the
installation directory or the exact headless executable path:

The configured release is Ghidra 12.1.4, whose official Windows requirements
specify a 64-bit JDK 21 minimum. The existing JDK 23 installation is used via
the current Java `PATH`; no persistent Java environment changes are required.
Ghidra 12.2 requires JDK 25, so it is not selected for this JDK configuration.

```powershell
$env:BINARYLENS_GHIDRA_HOME = "C:\Tools\ghidra"
# Or specify the headless launcher directly:
$env:BINARYLENS_GHIDRA_HEADLESS = "C:\Tools\ghidra\support\analyzeHeadless.bat"
```

On platforms where the launcher is not a `.bat` file, set
`BINARYLENS_GHIDRA_HEADLESS` to that platform's `analyzeHeadless` path. Outside
the default Windows location, use one of the environment variables above.
BinaryLens does not modify system environment variables. Optional execution controls
include `BINARYLENS_GHIDRA_TIMEOUT` (1-600 seconds),
`BINARYLENS_GHIDRA_MAX_FUNCTIONS` (1-1000), and
`BINARYLENS_GHIDRA_MAX_PSEUDOCODE_CHARS` (1-100000). Defaults are 120 seconds,
200 functions, and 20,000 characters per function. Auto-analysis may use 60% of the
time limit. If it needs more, the functions found so far are still returned with
status `partial` and the code `ghidra_analysis_incomplete`. At the time limit the
whole Ghidra process tree is stopped. Headless projects are
created in isolated temporary directories and removed after each request.
Ghidra is run with an argument list, without shell command construction, and
its output and execution time are bounded. The application starts and remains
usable when Ghidra is not installed; Ghidra and decompilation report
`unavailable` until it is configured.

Example response outline:

```json
{
  "sample_id": "d85f4357-28a5-4bdd-8d55-3d9bff2c7af1",
  "file_format": "PE",
  "architecture": "x86",
  "bitness": 32,
  "endianness": "little",
  "status": "partial",
  "disassembly": {
    "status": "completed",
    "instruction_count": 2,
    "processed_bytes": 512,
    "instructions": [
      {
        "address": 4198528,
        "mnemonic": "nop",
        "operands": "",
        "bytes": "90"
      }
    ]
  },
  "function_analysis": {
    "status": "completed",
    "functions": [
      {
        "name": "CreateFileW",
        "start_address": null,
        "classification": "symbol_derived",
        "source": "pe_import",
        "imported": true,
        "exported": false,
        "library": "KERNEL32.dll"
      }
    ],
    "heuristic_code_regions": [
      {
        "name": ".text",
        "start_address": 4198400,
        "end_address": 4198912,
        "classification": "heuristic_code_region"
      }
    ]
  },
  "ghidra": {
    "available": false,
    "status": "unavailable",
    "error": {
      "code": "ghidra_not_configured",
      "message": "Ghidra is not configured."
    },
    "functions": []
  },
  "decompilation": {
    "status": "unavailable",
    "functions": []
  },
  "errors": [],
  "warnings": []
}
```

Component results use explicit `completed`, `partial`, `unavailable`, `failed`,
`unsupported`, or `empty` statuses. The overall status is `completed` only when no
component is partial, failed, or unavailable. Decompiled C-like pseudocode is an approximation produced by
Ghidra; it does not necessarily reconstruct the original source code. Neither
Capstone nor Ghidra executes the uploaded binary.

### Limitations

- ELF shared libraries are listed, but symbol-to-library attribution is not
  reliable for every binary and may be left unset.
- Section permissions are based on PE characteristics or ELF load-segment flags
  where available; ELF section flags alone do not provide a read bit.
- Entropy cannot distinguish compression, encryption, or packing by itself.
- Parsers process untrusted files within the API process. The 25 MB input and
  result limits reduce resource use but do not replace process isolation,
  timeouts, or deployment-level hardening. This project is not represented as
  production-secure.
- Capstone currently supports disassembly for x86 and x86-64 only. PE/ELF
  metadata and function symbols may still be reported for other architectures,
  but instruction decoding is explicitly unsupported.
- Ghidra must be installed and configured separately to produce confirmed
  function analysis and pseudocode. Its headless analysis is subject to the
  configured process timeout and output limits; parser and decompiler results
  can vary with Ghidra versions and binary metadata.
- Stripped binaries may have no symbol-derived functions. Executable-section
  ranges are reported as heuristic code regions, not as verified functions.
- Decompilation is approximate and may omit functions when limits are reached
  or Ghidra cannot analyze them.

## Security protection analysis

Module 4 is isolated in `app/security_protections/` and is exposed through
`POST /samples/{sample_id}/security-protections`. The endpoint accepts only a
canonical sample UUID and resolves the file through the same confined sample
store used by Modules 2 and 3. It never accepts a filesystem path or executes a
sample. Parser failures are returned as safe, structured results.

PE checks read the optional-header DLL characteristics for ASLR, DEP/NX, and
High Entropy VA, and inspect load-configuration metadata for Control Flow Guard,
SafeSEH, and a security-cookie pointer. SafeSEH is applicable only to 32-bit
x86 PE images. ASLR is reported as `disabled` when the Dynamic Base flag is set but
relocation data was stripped, because the loader then cannot move the image. CET compatibility is reported as `unknown` because the installed
`pefile` parser does not expose a reliable field for that determination.

ELF checks use `e_type`, entry point, and `PT_INTERP` metadata to assess PIE;
`PT_GNU_STACK` for stack execution; `PT_GNU_RELRO` plus `DT_BIND_NOW`,
`DF_BIND_NOW`, or `DF_1_NOW` for RELRO; symbol tables for stack-canary
indicators; dynamic tags (read through `PT_DYNAMIC` when section headers are
missing) for RPATH/RUNPATH; and `PT_LOAD` flags for writable
and executable segments. RPATH/RUNPATH results describe whether entries are
present, not whether their paths are safe.

Every protection result includes its name, format, status, evidence,
explanation, significance, and limitations. Statuses mean:

- `enabled` / `disabled` — supported metadata indicates the mechanism is enabled
  or disabled.
- `partial` — some supporting evidence is present, but it does not establish
  complete protection.
- `not_present` — the relevant metadata or indicator was not found; this is not
  a claim that the mechanism is disabled.
- `not_applicable` — the mechanism does not apply to the binary type or
  architecture.
- `unknown` — metadata is missing, ambiguous, or could not be parsed.

The top-level status is `completed`, `partial`, `failed`, or `unsupported`;
`summary` counts per-protection statuses and `errors` contains safe issue codes
and messages.

Abbreviated example response (one protection shown; `summary` counts all results):

```json
{
  "sample_id": "d85f4357-28a5-4bdd-8d55-3d9bff2c7af1",
  "file_format": "ELF",
  "status": "completed",
  "summary": {
    "enabled": 3,
    "disabled": 0,
    "partial": 1,
    "not_applicable": 0,
    "not_present": 2,
    "unknown": 1
  },
  "protections": [
    {
      "name": "relro",
      "file_format": "ELF",
      "status": "enabled",
      "evidence": [
        "PT_GNU_RELRO program header is present.",
        "NOW binding metadata is present (DT_BIND_NOW, DF_BIND_NOW, or DF_1_NOW)."
      ],
      "explanation": "GNU_RELRO and immediate binding metadata indicate full RELRO.",
      "security_significance": "RELRO can make selected relocation-related memory read-only after loading.",
      "limitations": [
        "Static metadata does not verify runtime loader behavior."
      ],
      "error_code": null
    }
  ],
  "errors": []
}
```

### Limitations

- These are static metadata observations, not proof of exploitability, runtime
  policy, or comprehensive function-by-function protection.
- ELF `ET_DYN` without an interpreter may be a static PIE or a shared object;
  ambiguous cases remain `unknown` or `not_applicable`.
- Missing ELF `PT_GNU_STACK` metadata is reported as `not_present`; the effective
  default is platform-dependent.
- Stack-cookie symbols and PE security-cookie pointers indicate binary-level
  support only and do not prove that every function is protected.
- CET compatibility is not determined. ELF dynamic strings, sections, segments,
  and symbols are scanned with explicit limits; no runtime behavior is tested.
- Parsers process untrusted files within the API process. The existing 25 MB
  upload limit and bounded scans reduce resource use but do not replace process
  isolation or deployment-level hardening. This project is not represented as
  production-secure.

## Vulnerability intelligence

Module 5 consumes bounded results from Modules 2, 3, and 4 and is exposed through
`POST /samples/{sample_id}/vulnerability-intelligence`. It accepts only a
canonical upload UUID and uses the existing confined sample resolver. Uploaded
PE or ELF binaries, extracted strings, disassembly, and pseudocode are never
executed.

The engine currently provides deterministic indicators for:

- imports of potentially unsafe memory APIs such as `strcpy`, `gets`, `sprintf`,
  and `memcpy`;
- command-execution APIs such as `system`, `popen`, `WinExec`,
  `ShellExecuteA/W`, and `CreateProcessA/W`;
- command-like strings and command API/string co-occurrence;
- sections measured above 7.2 bits per byte after at least 256 bytes are
  analyzed;
- disabled or missing PE/ELF protections reported by Module 4;
- ELF relative RPATH/RUNPATH entries;
- suspicious writable and executable PE section, ELF section, or ELF segment observations.

Findings are rule-based manual-review observations. An API import, string,
high-entropy section, or missing protection does not prove unsafe behavior,
malware, command injection, or exploitability. The engine does not establish
data flow or runtime behavior and does not perform CVE or external vulnerability
database matching.

Supported CWE mappings include CWE-78, CWE-120, CWE-676, CWE-427, CWE-693,
and CWE-732 where evidence justifies a mapping. Unsafe import indicators in
this implementation intentionally have no CWE-120/121/122 mapping because import
presence does not establish a buffer-overflow call or data flow.

Example response shape:

```json
{
  "sample_id": "d85f4357-28a5-4bdd-8d55-3d9bff2c7af1",
  "file_format": "PE",
  "status": "partial",
  "overall_risk": "Medium",
  "summary": {
    "total_findings": 2,
    "findings_by_severity": {
      "Critical": 0,
      "High": 0,
      "Medium": 1,
      "Low": 0,
      "Informational": 1
    },
    "findings_by_category": {
      "missing_security_protection": 1,
      "suspicious_indicator": 1
    },
    "manual_review_count": 2,
    "important_observations": [
      "ASLR support is disabled",
      "Potentially unsafe memory or string API imported"
    ]
  },
  "findings": [
    {
      "finding_id": "vi-...",
      "rule_id": "VI-PROTECT-ASLR",
      "rule_name": "aslr_disabled",
      "title": "ASLR support is disabled",
      "category": "missing_security_protection",
      "severity": "Medium",
      "confidence": 85,
      "evidence_quality": "strong",
      "status": "requires_manual_review",
      "cwe_id": "CWE-693",
      "cwe_name": "Protection Mechanism Failure",
      "evidence": [
        {
          "source_module": "module_4_security_protections",
          "evidence_type": "protection:aslr",
          "detail": "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE is not set."
        }
      ],
      "source_modules": ["module_4_security_protections"],
      "limitations": [
        "Runtime ASLR policy and actual exploitability are not tested."
      ],
      "recommendation": "Enable compatible relocations and Dynamic Base support."
    }
  ],
  "components": {
    "module_2_static_analysis": {"status": "completed", "error_code": null},
    "module_3_reverse_engineering": {"status": "partial", "error_code": null},
    "module_4_security_protections": {"status": "completed", "error_code": null}
  },
  "errors": [],
  "limitations": [
    "Findings are rule-based static indicators and do not establish exploitability.",
    "Uploaded binaries are never executed.",
    "No dynamic taint analysis or CVE matching is performed."
  ]
}
```

Confidence expresses evidence strength, not exploitability. Independent evidence
from different modules adds up to 10 points; a finding that uses evidence from a
partial or truncated module loses 15 points. The base value is fixed for each rule
and is not a measured probability. The maximum confidence is 95. Sample-level risk is the
highest deduplicated finding severity, never the sum of findings. A result with
no findings defaults to `Informational`. When the assessment itself fails, the
dashboard and report show "not assessed" instead.

Processing is bounded for imported symbols, strings, sections, instructions,
pseudocode, candidates, and evidence. Malformed upstream records are ignored or
reported safely. One upstream component failure does not prevent available
results from other components from being correlated.

## Threat intelligence (VirusTotal, optional)

Module 8 asks [VirusTotal](https://www.virustotal.com) whether security engines already know a file.
It answers the question "is this file known to be malicious?" with the engines' own votes.

**How it works**

1. BinaryLens computes MD5, SHA-1 and SHA-256 on your computer, plus an import hash for Windows files.
2. It sends **only the SHA-256 hash** to VirusTotal. The file is never uploaded, because
   anything uploaded to VirusTotal can be seen by security companies.
3. It shows how many engines flagged the file, which engines, VirusTotal's threat label,
   and a link to the full VirusTotal page.

**Set up (free key)**

1. Create a free VirusTotal account and copy your API key from your profile.
2. Set it as an environment variable, then start BinaryLens in the same window:

```powershell
$env:VIRUSTOTAL_API_KEY = "paste-your-key-here"
python -m uvicorn app.main:app --port 8001
```

Without a key, the module still shows the local hashes and a link, and every other module works as before.
The key is read from the environment only. It is never saved, logged or sent to the browser.
Do not put it in a file that you commit.

**How to read the result**

| Result | Meaning |
|---|---|
| Flagged by security engines | At least one engine calls the file malicious. One to three detections are often false alarms, so check which engines. |
| Called suspicious | Engines see suspicious behaviour but none call it malicious. |
| No detections | No engine flagged it. This does **not** prove the file is safe. |
| Not known to VirusTotal | The hash has never been seen. New, rare and private files are often unknown. This does **not** prove the file is safe. |
| No result | No key, no internet, a rejected key, or the free limit was reached (4 lookups a minute, 500 a day). |

The endpoint is `POST /samples/{sample_id}/threat-intelligence`. Results are cached for 10 minutes.
Tests use a fake VirusTotal, so they need no key and no internet.

## Dashboard

The vanilla HTML/CSS/JavaScript dashboard lives in `frontend/` and is served
from the FastAPI application root. No frontend package installation or external
font/CDN dependency is required.

Start the application from the project directory:

```powershell
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000/> for the dashboard or
<http://127.0.0.1:8000/docs> for the API documentation. Choose or drag in a
sample and upload it; after a successful upload, the returned UUID becomes the
active sample ID used by each analysis action. A canonical UUID can also be
pasted into the active-sample field. Dashboard activity summaries are derived
only from actual API responses and browser `sessionStorage` state for the
current session; detailed analyzer results are fetched when their section is
run.

The dashboard calls these existing routes:

- `GET /health` — backend connectivity indicator.
- `POST /upload` — multipart upload and sample identification.
- `POST /samples/{sample_id}/analysis` — Module 2.
- `POST /samples/{sample_id}/reverse-engineering` — Module 3.
- `POST /samples/{sample_id}/security-protections` — Module 4.
- `POST /samples/{sample_id}/vulnerability-intelligence` — Module 5.
- `GET /samples/{sample_id}/report` — Module 7 PDF download.

Uploads display progress when the browser reports it. Analysis requests show
loading, error, partial, unavailable, and empty states based on the returned
data. Strings, filenames, symbols, and pseudocode are rendered as text nodes;
they are never interpreted as HTML or JavaScript. The dashboard does not
execute sample files or extracted content.

Addresses and file offsets are shown in hexadecimal (`0x00401000`); tables can be
searched by the shown value, the value without leading zeros, or the decimal value.
Large tables are split into pages instead of being cut off. Pseudocode and
disassembly are highlighted in the browser. Statuses from the API are shown as
returned: `partial`, `failed`, `unavailable` and `unknown` are never shown as
completed. A library search path (RPATH/RUNPATH) that the API reports as
`enabled` is shown as "Present" in amber, because finding one is not a protection.

The current dashboard is session-oriented, not a persistent sample-management
or authentication system. Its session counts only reflect successful API
responses observed in the current browser session. Large result sets are capped
in the UI view; the API response remains the authoritative source.

## PDF security reports

Module 7 uses ReportLab to generate reports in memory. Download a report from
the dashboard's **Security assessment report** section for the active sample, or
call:

```text
GET /samples/{sample_id}/report
```

The endpoint accepts only a canonical uploaded sample UUID and returns
`application/pdf` with an attachment filename and report identifier. It resolves
the sample using the existing confined sample resolver; it does not accept a
filesystem path or execute the uploaded file. The report request freshly
collects Module 2–4 results and passes those same results into Module 5, avoiding
a second reverse-engineering/Ghidra run.

Each report has a cover, a linked contents page, and eleven numbered sections:
executive summary, security overview, analyzed file, static analysis, reverse
engineering, security protections, findings, prioritized recommendations,
technical evidence appendix, glossary, and methodology and limitations. Sections
1, 2 and 8 are written for non-technical readers. Sections 4 to 7 and 9 hold the
evidence. Unknown, partial and unavailable results are labelled as such and are
never shown as disabled or clean.

Findings that share a rule and severity are explained once, and every finding
keeps its own reference, ID, confidence and evidence. Findings and overall risk come from the existing
Module 5 manager; the report generator does not calculate an alternative risk
score.

Output defaults are limited to 60 strings (300 characters each), 120 imports,
64 sections, 80 disassembly instructions, 60 functions, 5,000 pseudocode
characters (at most 8 functions), 200 findings, 12 evidence entries per finding,
4,000 characters for other text fields, and a 20 MiB PDF. The report always states
how many entries were left out; the API returns the longer lists. Limits can be changed within validated bounds using
`BINARYLENS_REPORT_MAX_STRINGS`, `BINARYLENS_REPORT_MAX_STRING_CHARS`,
`BINARYLENS_REPORT_MAX_IMPORTS`, `BINARYLENS_REPORT_MAX_SECTIONS`,
`BINARYLENS_REPORT_MAX_INSTRUCTIONS`, `BINARYLENS_REPORT_MAX_FUNCTIONS`,
`BINARYLENS_REPORT_MAX_PSEUDOCODE_CHARS`,
`BINARYLENS_REPORT_MAX_FINDINGS`, `BINARYLENS_REPORT_MAX_EVIDENCE`,
`BINARYLENS_REPORT_MAX_TEXT_CHARS`, and
`BINARYLENS_REPORT_MAX_OUTPUT_BYTES`.

New uploads retain the original display filename in a UUID-derived
`*.metadata.json` sidecar; it is never used as a path. Existing samples uploaded
before this metadata was added may not have a recoverable original filename, so
their report explicitly marks it unavailable. Reports are generated on demand
and are not stored on disk. The confidentiality footer is a document label, not
an access-control mechanism; this application does not add authentication.

## Run tests

```powershell
pytest
```

## Project layout

- `app/main.py` — creates the FastAPI application and registers API routes.
- `app/api/routes/health.py` — provides a minimal health-check endpoint.
- `app/api/routes/upload.py` — exposes the sample upload endpoint.
- `app/api/routes/analysis.py` — exposes the static-analysis request endpoint.
- `app/api/routes/reverse_engineering.py` — exposes the UUID-only Module 3 endpoint.
- `app/api/routes/security_protections.py` — exposes the UUID-only Module 4 endpoint.
- `app/api/routes/vulnerability_intelligence.py` — exposes the UUID-only Module 5 endpoint.
- `app/api/routes/threat_intelligence.py` — exposes the UUID-only Module 8 endpoint.
- `app/api/routes/reports.py` — returns an in-memory PDF for a stored sample UUID.
- `app/threat_intelligence/` — local hashing (`hashing.py`), the VirusTotal hash lookup (`virustotal.py`),
  the manager, and the response models.
- `frontend/index.html` — dashboard layout and navigation.
- `frontend/css/dashboard.css` — responsive light-theme presentation.
- `frontend/css/icons.css` — interface icons, drawn as CSS masks.
- `frontend/js/api.js` — centralized API calls, upload progress, and safe HTTP errors.
- `frontend/js/dashboard.js` — session state, uploads, analysis requests, overview, and navigation.
- `frontend/js/views.js` — module result views, finding cards, and the severity chart.
- `frontend/js/ui.js` — shared tables with search, filters and pages, tabs, toasts, and tooltips.
- `frontend/js/highlight.js` — syntax highlighting for pseudocode and disassembly, built from text nodes.
- `frontend/assets/logo.svg` — BinaryLens logo.
- `app/services/report_generation/` — collects bounded Modules 1–5 data and renders
  safe, paginated ReportLab PDFs. `pdf_generator.py` assembles the document,
  `sections.py` builds the content, `components.py` holds the charts, cards and
  tables, `knowledge.py` holds the plain-language explanations, and `theme.py`
  holds colours, fonts and text escaping.
- `app/services/upload_service.py` — streams uploads, validates signatures and
  headers, enforces the size limit, and stores valid samples plus UUID-keyed display metadata.
- `app/static_analysis/__init__.py` — exports the analysis manager and report model.
- `app/static_analysis/interfaces.py` — defines the analyzer contract and shared file-format type.
- `app/static_analysis/models.py` — defines the structured analysis report.
- `app/static_analysis/manager.py` — validates sample UUIDs, safely resolves stored paths,
  coordinates all four analyzers, and isolates analyzer failures.
- `app/static_analysis/analyzers/__init__.py` — exports the four analyzers.
- `app/static_analysis/analyzers/strings.py` — bounded ASCII and UTF-16LE strings extraction.
- `app/static_analysis/analyzers/imported_functions.py` — bounded PE import and ELF dynamic-symbol extraction.
- `app/static_analysis/analyzers/sections.py` — PE/ELF section metadata and informational permissions.
- `app/static_analysis/analyzers/entropy.py` — bounded per-section Shannon entropy analysis.
- `app/reverse_engineering/metadata.py` — reads PE/ELF architecture and section metadata.
- `app/reverse_engineering/disassembly.py` — bounded Capstone disassembly of executable sections.
- `app/reverse_engineering/functions.py` — reports symbol-derived functions and heuristic code regions.
- `app/reverse_engineering/ghidra.py` — optional bounded Ghidra headless runner and result parser.
- `app/reverse_engineering/ghidra_scripts/BinaryLensExport.java` — exports Ghidra function metadata and decompiler output.
- `app/reverse_engineering/manager.py` — coordinates independent Module 3 components through the safe sample resolver.
- `app/reverse_engineering/models.py` — defines the structured reverse-engineering response.
- `app/security_protections/` — contains the PE/ELF protection analyzers, secure
  sample-resolution manager, and structured report models.
- `app/services/vulnerability_intelligence/` — contains deterministic rules,
  evidence correlation, CWE mapping, severity summaries, and upstream integration.
- `app/services/` — holds application business logic.
- `app/utils/logging_config.py` — configures basic application logging.
- `samples/` — stores accepted samples under generated UUID filenames.
- `tests/test_main.py` — tests the health-check and upload endpoints.
- `tests/test_static_analysis.py` — tests sample resolution, API errors, structured
  reports, and per-analyzer failure isolation.
- `tests/test_strings_analyzer.py` — tests string encodings, offsets, filtering,
  deduplication, and extraction limits.
- `tests/test_imported_functions.py` — tests PE imports, ELF symbols and
  relocations, malformed inputs, and parser errors using synthetic files.
- `tests/test_section_analyzer.py` — tests PE/ELF sections and malformed/missing tables.
- `tests/test_entropy_analyzer.py` — tests entropy values, section byte counts, and malformed data.
- `tests/test_reverse_engineering.py` — tests architecture, disassembly, function evidence, Ghidra mocks, and API responses.
- `tests/test_security_protections.py` — tests PE/ELF protection metadata,
  malformed input, partial results, and API behavior with synthetic fixtures.
- `tests/test_vulnerability_intelligence.py` — tests Module 5 rules,
  correlation, severity, component failure isolation, and UUID-only API behavior.
- `tests/test_frontend.py` — tests dashboard/static asset serving and safe text rendering.
- `tests/test_report_generation.py` — tests PDF generation, limits, UUID errors,
  metadata handling, partial results, and dashboard report downloads.
- `tests/test_audit_regressions.py` — checks the defects from `AUDIT_REPORT.md` on real
  compiled programs; one test runs Ghidra and is skipped when it is not installed.
- `tests/fixtures/` — small harmless programs and their source code, never executed.
- `tests/binary_fixtures.py` — builds benign synthetic PE and ELF fixtures for tests.
- `requirements.txt` — lists runtime and test dependencies.

# BinaryLens: independent technical audit

Date: 19 December 2026. Sections A to F describe the project **before** any fixes. Section G lists what was fixed in phase 2 and how it was checked.

**How it was checked.** I read the code path from upload to PDF, then ran BinaryLens on 28 accepted harmless samples and compared the results with tools and parsers that do not use BinaryLens code: GNU `readelf`, `objdump`, `nm` and `strings`, my own PE header parser, and my own script run directly in Ghidra. A further 121 ELF files already on this computer were used for the ELF header checks. No sample was executed.

---

## A. Overall verdict

**Functionally strong, but needs improvements.**

The analysis is real. Disassembly, imports, sections, entropy, protection flags and pseudocode come from the uploaded file and matched the independent references. There are no Critical defects and I found no invented results.

Four things keep it from a higher rating:

1. For Linux PIE programs and shared libraries, Ghidra addresses do not match the rest of the report.
2. Ghidra failed on 4 of 22 samples, including a copy of Windows Notepad.
3. The status "completed" is shown when parts are incomplete or empty.
4. The 152 tests pass, yet none of them runs real Ghidra or uses a real compiled program, so they miss these problems.

---

## B. Module-by-module results

### Module 1: Upload and identification. Working
- **Verified:** SHA-256 matched for every accepted upload. A wrong extension, a truncated header and path tricks in the file name were rejected or neutralised. Invalid sample IDs return 400 and unknown IDs return 404.
- **Incomplete:** only `.exe .dll .sys .elf` are accepted, so normal Linux programs (no extension), `.so` and `.o` files must be renamed first.
- **Problem:** a 300 MB upload was read completely before the 413 reply.
- **Code:** `app/services/upload_service.py`

### Module 2: Static analysis. Working, with limits
- **Verified:** sections matched with 0 differences, and entropy matched within 0.000001. Imports matched on all 8 PE files compared and all 121 extra ELF files. All reported string offsets were correct.
- **Incomplete:** the 4,000-string cap is filled by ASCII text first. In the curl sample, 0 of 50 wide (UTF-16) strings were returned.
- **Misleading:** a truncated PE is reported as having no imports. An ELF without section headers is reported as having no sections or imports.
- **Code:** `app/static_analysis/analyzers/` (`strings.py: _scan_runs`, `imported_functions.py`, `sections.py`, `entropy.py`)

### Module 3: Reverse engineering. Core is correct, presentation is not yet reliable
- **Verified:** see section C.
- **Incorrect:** PIE address mismatch, placeholder functions labelled "confirmed", padding shown as instructions, and an overall status that hides partial results.
- **Incomplete:** x86 and x86-64 only, at most 25,000 instructions and 200 Ghidra functions.
- **Code:** `app/reverse_engineering/` (`metadata.py`, `disassembly.py`, `functions.py`, `ghidra.py: _run, _parse_output`, `manager.py: _merge_functions, _overall_status`, `ghidra_scripts/BinaryLensExport.java`)

### Module 4: Security protections. Strong
- **Verified:** PE flags matched a raw header parse on all 10 PE files checked. On 121 ELF files, NX, RELRO, canary, RPATH, RUNPATH and writable+executable results all matched `readelf`. "Unknown" is kept separate from "disabled".
- **Conservative:** PIE is "unknown" for 32 shared libraries. This is safe, but "not applicable" would be clearer.
- **Incorrect or misleading:** ASLR is "enabled" when relocations were stripped, full RELRO is shown as partial when section headers are missing, and MinGW stack protection is missed.
- **Code:** `app/security_protections/pe.py`, `elf.py: _inspect_dynamic, _inspect_symbols`

### Module 5: Vulnerability intelligence. Honest rules engine, limited depth
- **Verified:** it produced 46 findings over 16 samples. The wording avoids claiming exploitability, and CWE is left empty for import-only findings.
- **Incorrect:** an ELF-worded finding appears on PE files, and a function is counted as evidence for itself.
- **Incomplete:** 16 rules, none rated High or Critical. Many common API variants are missed.
- **Misleading if described wrongly:** confidence is a fixed number chosen per rule, not a measured probability.
- **Code:** `app/services/vulnerability_intelligence/rules.py`, `correlation.py`, `severity.py`, `manager.py`

### Module 6: Dashboard. Working, one serious display problem
- **Verified in a browser:** the protection results matched the API. HTML placed in a file name and inside a binary was shown as text and did not run.
- **Incorrect:** old results stay on screen after a new sample is uploaded.
- **Misleading:** addresses are in decimal, while everything else in the field uses hexadecimal. Pseudocode status always has the "completed" colour.
- **Code:** `frontend/js/dashboard.js`, `frontend/js/api.js`

### Module 7: PDF report. Faithful to the other modules
- **Verified:** in the earlier check, 413 values were compared with the API and none were missing. In this audit, PDFs for 6 awkward samples were generated. Every Module 5 finding appeared, and a Ghidra timeout was stated openly ("Nothing has been invented to fill the gap").
- **Inherited errors:** it repeats upstream mistakes, such as duplicate PIE functions, wrong RELRO and the ELF wording on PE files. For the truncated PE it says "0 imported functions".
- **Code:** `app/services/report_generation/`

---

## C. Reverse engineering accuracy

| Question | Answer | Evidence |
|---|---|---|
| Does Capstone work correctly? | **Yes** for x86 and x86-64 code | 32-bit: 98.7% of 213,457 `objdump` instructions identical. Most of the rest is one truncated file that was not disassembled, plus data inside code. 64-bit and 32-bit against Ghidra: 18,488 of 18,488 identical |
| Are disassembly addresses right? | **Yes** | They are virtual addresses and matched both references |
| Is function detection reliable? | **Partly** | All 355 Ghidra functions matched a direct Ghidra run. In `mg_sym.exe`, 72 of 83 real function starts were found, 11 missed. In the stripped copy, 70 of 83 |
| Is Ghidra genuinely invoked? | **Yes** | Headless Ghidra 12.1.4 starts as a separate process and its output is parsed |
| Is the pseudocode real? | **Yes** | 355 of 355 functions matched text I exported directly from Ghidra |
| Is it semantically right? | **Yes, for the known code** | `add_numbers`, `loop_sum`, `pick` and `copy_in` were reconstructed correctly, stripped or not |
| Are functions and pseudocode linked correctly? | **Yes inside Ghidra results; no against disassembly for PIE ELF** | In `el32_pie.elf`, `add_numbers` is listed at 0x1000 and again at 0x11000 |
| Do stripped binaries work? | **Yes, with lost names** | Functions become `FUN_00401460`, as expected |
| Architectures | x86 and x86-64 | ARM64 is reported "unsupported", not guessed |

**Known limits**
- Disassembly is a linear sweep, so data or padding inside code can appear as instructions.
- Ghidra failed on 4 of 22 samples: `notepad` and `decompile` (time limit), and two `.so` files (output limit). On the x86-64 `.so`, Ghidra itself finished normally when I ran it directly.
- "Confirmed" currently means "Ghidra listed it", not "a person or symbol confirmed it".

---

## D. Independent validation

| Test | Independent expected result | BinaryLens result | Match? |
|---|---|---|---|
| SHA-256, all accepted files | Python `hashlib` | Same | Yes |
| Sections, all files | `readelf` / own PE parser | 0 differences | Yes |
| Entropy, all sections | Separate formula | Within 0.000001 | Yes |
| PE imports, 8 files | Own parser: 23 to 310 imports | Same names and addresses | Yes |
| ELF imports, 121 files | `readelf --dyn-syms` | Same | Yes |
| ELF NX, RELRO, canary, RPATH, RUNPATH, W+X, 121 files | `readelf` | Same | Yes |
| ELF PIE, 121 files | 89 clear cases, 32 shared libraries | 89 same, 32 "unknown" | Inconclusive for 32 |
| PE flags, 10 files | Raw header parse | Same | Yes |
| `mg_dynbase.exe` ASLR | Flag set, relocations stripped: cannot move | "enabled" | **No** |
| `mg_dynbase.exe` stack protection | Imports `__stack_chk_fail` | "not_present" | **No** |
| `lz_fullrelro_nosections.elf` RELRO | Full | "partial" | **No** |
| `mg_trunc.exe` imports | File is cut, cannot be known | "empty", completed | **No** |
| `curl32` wide strings | 50 | 0 (flagged as truncated) | **No** |
| 64-bit instructions, 2 PE + 2 ELF | Ghidra: 15,545 | All identical | Yes |
| `version64.dll` instruction count | 3,367 outside padding | 8,251 (4,884 are padding) | **No** |
| `el32_pie.elf` functions | 3 | 6 (each listed twice) | **No** |
| `g_lzfse.elf` functions | 54 with code in the file | 74 "confirmed", 20 are placeholders | **No** |
| `mg_sym.exe` functions | 83 from `nm` | 72 of them found | Partly |
| Pseudocode, 5 files | Direct Ghidra export: 355 | 355 identical | Yes |
| `mg_rwx.exe` finding | PE section is writable+executable | Titled "ELF has a writable and executable load segment" | **No** (fact right, wording wrong) |
| Ghidra limit of 5 s | Stops at about 5 s | Returned after 32.4 s | **No** |
| 480 damaged files | No crash | 452 accepted, no analyzer crash; 1 upload returned 500 | Inconclusive for 1 |

The single 500 was a Windows "Invalid argument" error when opening the stored file. The same file also cannot be opened outside BinaryLens. Antivirus blocking is likely, but I did not prove it.

### Main samples (first 16 characters of SHA-256)

| Sample | SHA-256 | What it is |
|---|---|---|
| el32_pie.elf | 97937f3ad983f772 | Hand-built 32-bit PIE, known source |
| el32_exec.elf | 5e44289ce818199e | Same code, fixed address |
| g_lzfse.elf | fcaab418bfd4fe3b | 64-bit Linux tool shipped with Ghidra |
| g_decompile.elf | 4a97ff9a3dbac575 | Large 64-bit Linux tool, 3.4 MB |
| lz_fullrelro_nosections.elf | dcbb9d203849698e | g_lzfse with changed headers |
| user_nonpie_dbg.elf | d3910285bfc7eee9 | 64-bit non-PIE with symbols |
| so_x86_64.elf / so_aarch64.elf | 7d1cd851b0d7e935 / 1811c685edd8bd08 | Shared libraries shipped with Ghidra |
| mg_sym.exe / mg_strip.exe | cb7a5e46d3e957ba / 1e06e283f3548d37 | MinGW program, with and without symbols |
| mg_dynbase.exe | f3556ef8fdb389e6 | MinGW, ASLR flag and stack protector |
| mg_rwx.exe | c0412db55ca3d1a8 | Writable and executable `.text` |
| mg_trunc.exe | ea7868ce59af49c3 | Truncated PE |
| win_version64.dll / win_where64.exe | cea99f212af557a9 / f51fab8041e5023d | Copies of Windows files |
| win_notepad64.exe / win_curl32.exe | 2d0b3948c1edc5c6 / 9c90db6f428ce428 | Copies of Windows files |

---

## E. Defects

### Critical
None found.

### High

**H1. Ghidra addresses are wrong for PIE ELF files and shared libraries**
- *Why it matters:* pseudocode cannot be matched to the disassembly, and functions appear twice. Most modern Linux programs are PIE.
- *Where:* `ghidra.py: _parse_output` (line 279), `BinaryLensExport.java` (line 81), `manager.py: _merge_functions` (line 224)
- *Reproduce:* analyse `el32_pie.elf`. Ghidra places base-0 files at 0x10000 (32-bit) or 0x100000 (64-bit), and the code does not subtract this.
- *Fix:* export Ghidra's image base and convert every address before merging.

**H2. Placeholder functions are labelled "confirmed"**
- *Why it matters:* 20 of 74 "confirmed" functions in `g_lzfse.elf` are 1-byte external placeholders outside the file, and they have meaningless "completed" pseudocode.
- *Where:* `BinaryLensExport.java` (lines 60 and 87), `ghidra.py` (line 367)
- *Fix:* skip Ghidra's EXTERNAL block, mark thunks as imports, and label automatic discoveries "Ghidra-detected" without removing the existing field.

**H3. Section padding is shown as instructions**
- *Why it matters:* 59% of the instructions for `version64.dll` do not exist in the program's code.
- *Where:* `metadata.py: _read_pe_metadata` uses the raw size and ignores the virtual size
- *Fix:* stop at the smaller of raw and virtual size.

**H4. Ghidra limits are not enforced, and useful results are lost**
- *Why it matters:* the time limit stops only the Windows launcher (`cmd.exe`), and the code then waits for the Java process. A 5 s limit took 32.4 s, and the default 120 s limit took 174 s and 207 s for the whole request. The browser gives up at 180 s. Separately, more than 1 MB of Ghidra log text causes the whole result to be discarded.
- *Where:* `ghidra.py: _run` (lines 210 to 277), `api.js` (line 1)
- *Fix:* stop the whole process tree, keep draining log text without failing, and make the browser limit longer than the server limit.

**H5. Old results stay on screen after changing sample**
- *Why it matters:* one file's results can be read as another's. The old sample ID is visible in the panel, but the active ID at the top is the new one.
- *Where:* `dashboard.js: setCurrentSample` (line 159), `recordUpload` (line 250)
- *Reproduce:* run protections, then upload another file. The old panel still says "completed".
- *Fix:* clear module panels when the sample changes.

### Medium

| ID | Defect and why it matters | Where | Reproduce | Fix |
|---|---|---|---|---|
| M1 | Overall status is "completed" when parts are partial or empty. This hides gaps and removes Module 5's confidence penalty | `manager.py: _overall_status` (252) | `win_curl32.exe`: disassembly and Ghidra partial, overall completed | Return "partial" if any part is partial |
| M2 | ELF without section headers: full RELRO shown as partial, and "no RPATH" stated without being able to check | `elf.py: _inspect_dynamic` (196) | `lz_fullrelro_nosections.elf` | Read the dynamic program header |
| M3 | ASLR "enabled" though the file cannot be moved | `pe.py` (120) | `mg_dynbase.exe` | Also check the relocations-stripped flag |
| M4 | Truncated PE reported as "no imports", protections "completed", and no partial disassembly | `imported_functions.py`, `metadata.py` | `mg_trunc.exe` | Report partial or unknown |
| M5 | String cap starves wide strings | `strings.py` (86) | `win_curl32.exe` | Reserve space per encoding |
| M6 | PE finding uses ELF title, text and fix advice. The PDF also credits it to a PT_LOAD segment | `rules.py` (424, 832) | `mg_rwx.exe` | Separate PE rule wording |
| M7 | A function is used as evidence for itself ("pseudocode for 'strcpy' calls 'strcpy'") | `rules.py: _called_api_names` (977) | `mg_strip.exe` | Ignore the function's own name and thunks |
| M8 | API list misses `__isoc99_scanf`, `sscanf`, `__strcpy_chk`, `wcscpy`, `lstrcpyA`, `strncpy`, `execve`, `_wsystem`, `ShellExecuteExW`, `CreateProcessAsUserW` | `rules.py` (30, 966) | Direct check of the name lists | Extend and normalise names |
| M9 | If every module fails, Module 5 still returns risk "Informational" (status is "failed") | `manager.py` (333) | Run with all inputs failed | Show "not assessed" in the dashboard and report |
| M10 | No real Ghidra test or real PE/ELF in the test suite | `tests/` | Ghidra tests use `_FakeProcess` | Add small real samples and an optional Ghidra test |
| M11 | No login, request limit or limit on simultaneous Ghidra runs; samples are never deleted; oversized uploads are fully read first | `app/main.py`, `upload_service.py` | 300 MB upload | Limit Ghidra to 1 or 2 runs, reject by size early, document local-only use |

### Low

| ID | Defect | Where |
|---|---|---|
| L1 | Dashboard addresses are decimal | `dashboard.js` (758, 770, 796, 817) |
| L2 | Pseudocode status always has the "completed" colour | `dashboard.js` (816) |
| L3 | MinGW stack protector not detected | `pe.py` (428) |
| L4 | CET always "unknown", although the file contains the value | `pe.py: _cet_result` (475) |
| L5 | SafeSEH ignores the NO_SEH flag; static PIE flag ignored | `pe.py`, `elf.py` |
| L6 | Wide string split at a 64 KB boundary in one alignment | `strings.py: _scan_runs` (142) |
| L7 | "Symbolized call" evidence never appeared in any sample, so the instruction address is always empty | `rules.py` (702) |
| L8 | Extensionless Linux programs, `.so` and `.o` rejected | `upload_service.py` |
| L9 | Missing browser security headers; most dependency versions not pinned | `app/main.py`, `requirements.txt` |

### Security checks that passed
Path tricks in names and IDs, script injection in the dashboard, unsafe functions (`eval`, `pickle`, `os.system`), temporary Ghidra folders (0 left over), and no execution of uploaded files.

### Test suite
152 passed, 1 warning. It covers error handling and response formats well, but it does not prove accuracy on real programs. The front-end tests read the text of the JavaScript files and do not run them.

---

## F. Final assessment

**Is it a credible semester project? Yes.** All seven modules work end to end with real tools, and the report is honest about uncertainty. The defects are specific and fixable without redesign.

### Claims you can make in the viva
- "It analyses PE and ELF files without executing them."
- "Disassembly uses Capstone and was checked against objdump and Ghidra."
- "Pseudocode comes from a real Ghidra run; 355 of 355 functions matched a direct export."
- "Protection checks agreed with readelf on 121 ELF files, apart from PIE on 32 shared libraries, which we report as unknown."
- "Unknown is never reported as disabled."
- "Findings are indicators that need review, not proven vulnerabilities."

### Claims to avoid
- "It finds vulnerabilities" or "it detects malware."
- "Confidence 85% means an 85% chance." It is a fixed value for each rule.
- "It detects every function" or "all confirmed functions are real."
- "It works on any binary or architecture."
- "Analysis always finishes within the time limit."
- "All tests pass, so the results are accurate."
- "ASLR enabled means the program is randomised at run time."

### Not verified
- `dumpbin` and `checksec` were not available. PE flags were checked with my own parser instead.
- Real 64-bit PIE pseudocode through BinaryLens: the 64-bit address shift was seen in Ghidra directly, but that sample hit the output limit inside BinaryLens.
- Behaviour with many users at once, ARM pseudocode quality, and large or packed real-world software.
- In this audit, PDFs were built from saved reverse engineering results, not from a fresh Ghidra run each time.

---

## G. Phase 2: fixes

High defects H1 to H5 and Medium defects M1 to M10 were fixed. M11 and all Low defects are **still open**.

| ID | What changed | Before | After (checked on the audit samples) |
|---|---|---|---|
| H1 | Ghidra loads ELF files linked at 0 at that address, and any remaining shift is removed | `el32_pie.elf`: 6 functions, two sets of addresses | 3 functions, same addresses as the disassembly |
| H2 | External placeholders are skipped. New field `identification` says how each function was found | `g_lzfse.elf`: 74 "confirmed", 20 not real | 54 |
| H3 | PE sections stop at their virtual size | `version64.dll` `.text`: 4,884 padding instructions | 0; `.text` has exactly the expected 3,367 |
| H4 | The whole process tree is stopped, long logs no longer discard results, and functions found before the limit are kept | 5 s limit took 32.4 s. 4 of 22 samples failed | 5.5 s. Those 4 samples now return 200 functions each |
| H5 | Module panels are cleared when the sample changes | Old results stayed visible | Cleared, checked in a browser |
| M1 | "completed" only when nothing is partial | `curl32`: completed | partial |
| M2 | Reads the dynamic program header when section headers are missing | RELRO partial, 0 imports | RELRO full, 20 imports |
| M3 | ASLR needs relocation data | `mg_dynbase.exe`: enabled | disabled, with both facts as evidence |
| M4 | Missing file data is reported, and available code is still decoded | "no imports", 0 instructions | partial, 2,706 instructions |
| M5 | Up to a quarter of the string limit is kept for wide strings | `curl32`: 0 of 50 | 50 of 50 |
| M6 | Separate PE rule `VI-PE-WX-SECTION` | ELF wording on a PE file | PE wording in API and PDF |
| M7 | A function is no longer evidence for itself | `strcpy` calls `strcpy` | Removed |
| M8 | More API names, including `__isoc99_*` and `*_chk` forms | 10 checked names missed | Recognised |
| M9 | Dashboard and PDF show "not assessed" when the assessment fails | "Informational" | "not assessed" |
| M10 | 38 new tests using real compiled programs, one with real Ghidra | 152 tests | 190 tests |

### How it was verified
- Full suite: **190 passed**, 1 warning.
- The 38 new tests were also run on the old code: 31 failed there. The other 7 are controls that should pass on both.
- The 121 ELF files were compared with `readelf` again: no change in accuracy.
- 327 of 327 functions and pseudocode texts still match a direct Ghidra export.

### Behaviour changes to know about
- More files now show "partial". This is the honest status; the analysis did not get worse.
- Only findings that use evidence from an incomplete module lose 15 confidence points. Before, one incomplete module lowered every finding.
- One existing test was changed, because it required a long Ghidra log to discard the result (defect H4).
- API changes are additions only: the fields `identification` and `missing_file_data`, the status code `ghidra_analysis_incomplete`, and the rule `VI-PE-WX-SECTION`.

### Remaining limits
- Large programs can still exceed Ghidra's time limit. They now return up to 200 functions marked "partial", and their pseudocode may be less accurate.
- `version64.dll` still lists 4,092 `int3` instructions from its `fothk` section. These bytes are really in the file.
- ELF files without section headers are still not disassembled by Capstone. Ghidra covers them, and the status is "partial".

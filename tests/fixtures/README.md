# Test binaries

Harmless programs built from the two source files here. Tests read them but never run them.

| File | Source | Notes |
|---|---|---|
| `mg_strip.exe` | `pe_sample.c` | MinGW gcc 6.3, 32-bit, symbols removed |
| `mg_dynbase.exe` | `pe_sample.c` | As above, with the ASLR flag but no relocation data |
| `el32_pie.elf` | `elf_sample.c` | gcc-compiled code in a hand-built 32-bit PIE linked at address 0 |

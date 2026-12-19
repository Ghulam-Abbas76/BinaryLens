"""Plain-language explanations keyed to existing Module 2-5 identifiers.

Nothing here is a result. Entries explain a status, rule, or term that an analysis
module actually returned; unknown identifiers fall back to the module's own text.
"""

import re
from dataclasses import dataclass

from app.services.vulnerability_intelligence.models import VulnerabilityFinding

# Module 5's high-entropy rule threshold, drawn as a reference line on the chart.
# tests/test_report_generation.py asserts it stays equal to the rule's own value.
HIGH_ENTROPY_THRESHOLD = 7.2

# --- Risk and severity --------------------------------------------------------
RISK_SUMMARY: dict[str, str] = {
    "Critical": "At least one finding was rated Critical. It should be reviewed "
    "immediately, before the file is used or distributed further.",
    "High": "At least one finding was rated High. It should be reviewed promptly, "
    "before the file is relied on.",
    "Medium": "The file is missing one or more important safety features. This does not "
    "show that the file is dangerous or can be attacked, but it would have less "
    "protection if a programming mistake were ever exploited.",
    "Low": "Only smaller hardening gaps were found. They are worth fixing in a normal "
    "maintenance cycle and do not show that the file can be attacked.",
    "Informational": "Nothing above the informational level was recorded. This is a "
    "reassuring result, but it is not a guarantee that the file is safe.",
}

SEVERITY_MEANING: tuple[tuple[str, str, str], ...] = (
    ("Critical", "A serious weakness with potentially severe consequences.", "Act immediately"),
    ("High", "A significant weakness that deserves prompt attention.", "Act soon"),
    ("Medium", "A meaningful gap in protection. Not proof that an attack is possible.",
     "Plan a fix"),
    ("Low", "A smaller gap in defence. Useful to close, rarely urgent.",
     "Fix in routine work"),
    ("Informational", "An observation that gives context and may need a closer look.",
     "Review when practical"),
)

PRIORITY_GROUPS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("Priority 1: act first", ("Critical", "High"), "Findings rated Critical or High."),
    ("Priority 2: plan a fix", ("Medium",), "Findings rated Medium."),
    ("Priority 3: routine improvement", ("Low",), "Findings rated Low."),
    ("Priority 4: review when practical", ("Informational",),
     "Informational findings. These need a human look, not necessarily a change."),
)

# --- Statuses -----------------------------------------------------------------
STATUS_TEXT: dict[str, tuple[str, str]] = {
    # raw status -> (label, tone)
    "completed": ("Completed", "good"),
    "ok": ("Completed", "good"),
    "empty": ("Completed, nothing found", "good"),
    "partial": ("Partly completed", "medium"),
    "failed": ("Failed", "critical"),
    "unsupported": ("Not supported", "neutral"),
    "unavailable": ("Not available", "neutral"),
    "unknown": ("Unknown", "neutral"),
}

MODULE_NAMES: dict[str, str] = {
    "module_2_static_analysis": "Static analysis (Module 2)",
    "module_3_reverse_engineering": "Reverse engineering (Module 3)",
    "module_4_security_protections": "Security protections (Module 4)",
    "correlation": "Evidence correlation (Module 5)",
}

CATEGORY_NAMES: dict[str, str] = {
    "potential_vulnerability": "Potential vulnerability",
    "security_weakness": "Security weakness",
    "suspicious_indicator": "Indicator to review",
    "missing_security_protection": "Missing protection",
    "informational_observation": "Observation",
}


def finding_nature(finding: VulnerabilityFinding) -> tuple[str, str]:
    """Separate facts read from the file from indicators and possibilities."""
    if finding.category == "potential_vulnerability":
        return (
            "Potential vulnerability, not confirmed",
            "The evidence is consistent with a vulnerability, but static analysis has "
            "not confirmed one.",
        )
    if finding.category in ("missing_security_protection", "security_weakness"):
        if finding.evidence_quality == "strong":
            return (
                "Confirmed property of the file",
                "The setting was read directly from the file's own header data. What is "
                "confirmed is the setting, not that anyone could exploit it.",
            )
        return (
            "Metadata indicator",
            "An expected marker was missing or incomplete. The protection could still "
            "exist in a form this check cannot see.",
        )
    if finding.category == "informational_observation":
        return ("Observation", "Context for the reader rather than a weakness.")
    return (
        "Heuristic indicator",
        "A pattern that is sometimes linked to problems and is also common in normal "
        "software. It needs a human to interpret it.",
    )


# --- Module 5 rules -----------------------------------------------------------
@dataclass(frozen=True)
class RuleGuide:
    """Reader-friendly wording for one Module 5 rule."""

    headline: str
    meaning: str
    why_care: str
    consequence: str
    verify: str
    build_hint: str | None = None
    entity_label: str = "Item"


RULE_GUIDES: dict[str, RuleGuide] = {
    "VI-PROTECT-ASLR": RuleGuide(
        "The program does not allow its memory location to be shuffled",
        "Windows can load a program at a different, unpredictable memory address each "
        "time it starts, a feature called ASLR. This file either does not ask for it or "
        "lacks the data Windows needs to do it.",
        "Predictable addresses remove a hurdle. It is like a building where every office "
        "has the same floor plan: someone who gets in already knows where to go.",
        "If the program also contained an exploitable bug, writing a reliable attack "
        "could be easier. No such bug is shown by this finding.",
        "Rebuild, analyze the new file with BinaryLens, and confirm ASLR is reported as "
        "enabled.",
        "Visual C++: /DYNAMICBASE. MinGW: -Wl,--dynamicbase, and keep relocation data.",
    ),
    "VI-PROTECT-DEP-NX": RuleGuide(
        "The program does not declare that its data areas must never run as code",
        "Data Execution Prevention (DEP, also called NX) keeps memory that holds data "
        "from being run as instructions. This file does not declare that it is "
        "compatible with that rule.",
        "Many classic attacks smuggle instructions in as ordinary data. DEP is one of the "
        "main defences against them.",
        "On systems where DEP is optional, injected data might be allowed to run if "
        "another bug made the injection possible.",
        "Rebuild, analyze the new file with BinaryLens, and confirm DEP/NX is reported as "
        "enabled.",
        "Visual C++: /NXCOMPAT. MinGW: -Wl,--nxcompat.",
    ),
    "VI-PROTECT-CFG": RuleGuide(
        "The program does not check its indirect jumps",
        "Programs often decide at run time which function to call next. Control Flow Guard "
        "(CFG) checks that each such jump lands on an approved target. The file's metadata "
        "shows no CFG support.",
        "Attackers who corrupt memory often try to redirect these jumps. CFG narrows where "
        "they can go.",
        "One additional layer of defence is missing. Other protections may still apply.",
        "Rebuild, analyze the new file with BinaryLens, and confirm CFG is reported as "
        "enabled.",
        "Visual C++: /guard:cf for both the compiler and the linker.",
    ),
    "VI-PROTECT-PE-STACK-COOKIE": RuleGuide(
        "No sign of stack overwrite alarms was found",
        "Compilers can place a secret value, called a cookie or canary, next to sensitive "
        "data on the stack (a program's short-term working memory). If the value changes, "
        "the program stops. The usual marker for this was not found.",
        "The alarm catches a common kind of memory mistake before it can be used to take "
        "control.",
        "Some memory overwrites might go unnoticed. The marker is only indirect evidence, "
        "so some functions may still be protected.",
        "Check the build settings, rebuild, and inspect a few functions for cookie checks. "
        "Then confirm that BinaryLens reports the indicator.",
        "Visual C++: /GS (on by default). MinGW: -fstack-protector-strong; note that MinGW "
        "builds may not set the Windows marker even when protected.",
    ),
    "VI-PROTECT-PIE": RuleGuide(
        "The program always loads at the same memory address",
        "A position-independent executable (PIE) can be loaded anywhere in memory. This "
        "file is built for one fixed address instead.",
        "Fixed addresses make a program's layout predictable, which weakens the operating "
        "system's address shuffling (ASLR).",
        "If the program also contained an exploitable bug, attacking it could be easier. "
        "No such bug is shown by this finding.",
        "Rebuild, analyze the new file with BinaryLens, and confirm PIE is reported as "
        "enabled.",
        "GCC or Clang: compile with -fPIE and link with -pie.",
    ),
    "VI-PROTECT-ELF-NX": RuleGuide(
        "The program asks for a stack that can run code",
        "The stack is short-term working memory and should only hold data. This file "
        "requests a stack from which instructions can also run.",
        "Attackers who manage to place data on the stack could try to run it as code.",
        "A basic defence against injected code is weakened. Actual behaviour depends on "
        "the operating system.",
        "Relink, analyze the new file with BinaryLens, and confirm that the non-executable "
        "stack is reported as enabled.",
        "GCC or Clang: link with -z noexecstack and check hand-written assembly files.",
    ),
    "VI-PROTECT-RELRO-NONE": RuleGuide(
        "The program's address tables are not locked after start-up",
        "When a Linux program starts, it fills in tables with the addresses of shared "
        "functions. RELRO makes such tables read-only afterwards. No RELRO marker was "
        "found.",
        "Tables that stay writable are a known target, because changing an entry can "
        "redirect the program.",
        "An attacker who could already write to memory would have one more useful target.",
        "Relink, analyze the new file with BinaryLens, and confirm RELRO is reported as "
        "enabled.",
        "GCC or Clang: link with -Wl,-z,relro,-z,now.",
    ),
    "VI-PROTECT-RELRO-PARTIAL": RuleGuide(
        "The program's address tables are only partly locked after start-up",
        "When a Linux program starts, it fills in tables with the addresses of shared "
        "functions. Full RELRO makes them read-only afterwards. This file locks some of "
        "them, but not all.",
        "Tables that stay writable are a known target, because changing an entry can "
        "redirect the program.",
        "An attacker who could already write to memory would have one more useful target.",
        "Relink, analyze the new file with BinaryLens, and confirm RELRO is reported as "
        "enabled rather than partial.",
        "GCC or Clang: link with -Wl,-z,relro,-z,now.",
    ),
    "VI-PROTECT-ELF-CANARY": RuleGuide(
        "No sign of stack overwrite alarms was found",
        "Compilers can place a secret value, called a canary, next to sensitive data on "
        "the stack (a program's short-term working memory). If the value changes, the "
        "program stops. The usual names linked to this feature were not found.",
        "The alarm catches a common kind of memory mistake before it can be used to take "
        "control.",
        "Some memory overwrites might go unnoticed. The check relies on names that can be "
        "removed from a file, so protection may still exist.",
        "Rebuild, analyze the new file with BinaryLens, and confirm that a stack-canary "
        "indicator is reported.",
        "GCC or Clang: -fstack-protector-strong.",
    ),
    "VI-PROTECT-WX": RuleGuide(
        "Part of the program can be both changed and run",
        "Memory is safest when it is either writable (for data) or executable (for code), "
        "never both. At least one area of this file is marked as both.",
        "An area that can be changed and then run is convenient for injected code. Some "
        "legitimate tools, such as packers, also create such areas.",
        "Separation between data and code is weaker in that area.",
        "Adjust the build, analyze the new file with BinaryLens, and confirm that no area "
        "is reported as both writable and executable.",
        "Review linker scripts, section attributes and any packing step.",
    ),
    "VI-PE-WX-SECTION": RuleGuide(
        "Part of the program can be both changed and run",
        "Memory is safest when it is either writable (for data) or executable (for code), "
        "never both. At least one section of this file is marked as both.",
        "An area that can be changed and then run is convenient for injected code. Some "
        "legitimate tools, such as packers, also create such areas.",
        "Separation between data and code is weaker in that section.",
        "Adjust the build, analyze the new file with BinaryLens, and confirm that no "
        "section is reported as both writable and executable.",
        "Review section attributes (/SECTION), #pragma section and any packing step.",
    ),
    "VI-ELF-SEARCH-PATH": RuleGuide(
        "The program may look for its libraries in an unexpected folder",
        "The file contains a library search path that is empty or relative, so the folder "
        "that is searched can depend on where the program is started.",
        "If someone else could write to that folder, the program might load their library "
        "instead of the intended one.",
        "A wrong or planted library could be loaded. Whether the folder can be controlled "
        "by anyone else is unknown.",
        "Fix the path, analyze the new file with BinaryLens, and confirm that no relative "
        "search path is reported.",
        "Use $ORIGIN-based or absolute paths in the -rpath linker option.",
    ),
    "VI-API-UNSAFE-MEMORY": RuleGuide(
        "The program uses functions that are easy to misuse",
        "The file imports standard functions that copy or format text without always "
        "checking how much space is available. They are very common and can be used "
        "safely.",
        "If such a function receives more data than expected, it can overwrite "
        "neighbouring memory. This is called a buffer overflow.",
        "Possible crashes or memory corruption if a call is unchecked. An import does not "
        "show that the function is called, or called unsafely.",
        "Review each call, confirm that sizes are checked, and test the program with "
        "oversized input.",
        entity_label="Function",
    ),
    "VI-API-COMMAND-EXEC": RuleGuide(
        "The program is able to start other programs or commands",
        "The file imports a function that can launch commands. Installers, developer tools "
        "and many ordinary programs do this.",
        "If outside input reaches the command text unchecked, someone could make the "
        "program run a command of their choice. This is called command injection.",
        "Unwanted commands could run if input is not controlled. Nothing here shows that "
        "this is possible.",
        "Review each call and confirm that outside input cannot change the command.",
        entity_label="Function",
    ),
    "VI-STRING-COMMAND-COOCCURRENCE": RuleGuide(
        "The program can start commands and contains command-like text",
        "The file imports a function that can launch commands, and it also contains text "
        "that looks like a command. The two were found in the same file, but no link "
        "between them was established.",
        "Together they are a good starting point for a manual look at what the program "
        "might launch.",
        "Unwanted commands could run if input is not controlled. Nothing here shows that "
        "this is possible.",
        "Trace where the text is used and confirm that outside input cannot change it.",
    ),
    "VI-STRING-COMMAND-INDICATOR": RuleGuide(
        "The file contains text that looks like a command",
        "Some text inside the file resembles a command-line instruction. It could be help "
        "text, a test, or a real command.",
        "Command text can reveal what a program is meant to do.",
        "None by itself. The text may never be used.",
        "Find where the text is used and confirm its purpose.",
        entity_label="Text",
    ),
    "VI-ENTROPY-HIGH": RuleGuide(
        "Part of the file looks compressed or encrypted",
        "The bytes in one section are unusually evenly mixed. Compressed images, "
        "installers and encrypted data all look like this.",
        "Dense data cannot be inspected easily. Both ordinary compression and attempts to "
        "hide content produce it.",
        "None by itself. High entropy does not prove malware, packing or encryption.",
        "Identify what the section stores and confirm that it matches the expected build.",
        entity_label="Section",
    ),
}

CWE_PLAIN: dict[str, str] = {
    "CWE-693": "A protection that should defend the program is missing or incomplete.",
    "CWE-427": "The program may search for files in a location someone else could control.",
    "CWE-676": "The program uses a function that is easy to use unsafely.",
    "CWE-732": "Permissions allow more access than needed.",
    "CWE-78": "Outside input could change an operating-system command.",
    "CWE-120": "Data is copied without checking that it fits.",
    "CWE-121": "Data can overflow a buffer in the stack memory area.",
    "CWE-122": "Data can overflow a buffer in the heap memory area.",
}


# --- Module 4 protections -----------------------------------------------------
@dataclass(frozen=True)
class ProtectionGuide:
    """Reader-friendly wording for one Module 4 check."""

    name: str
    what: str
    matters: str
    absence: str


PROTECTION_GUIDES: dict[str, ProtectionGuide] = {
    "aslr": ProtectionGuide(
        "ASLR (address space layout randomization)",
        "Loads the program at a different memory address each time.",
        "Attackers cannot easily predict where things are.",
        "The program's memory layout may be predictable.",
    ),
    "dep_nx": ProtectionGuide(
        "DEP / NX (data execution prevention)",
        "Stops areas that hold data from being run as code.",
        "Blocks a classic way of injecting instructions.",
        "Injected data might be allowed to run on some systems.",
    ),
    "cfg": ProtectionGuide(
        "CFG (Control Flow Guard)",
        "Checks that indirect jumps land on approved functions.",
        "Makes it harder to hijack the program's flow.",
        "Redirected jumps may go unnoticed.",
    ),
    "safeseh": ProtectionGuide(
        "SafeSEH (safe exception handlers)",
        "Keeps a list of approved error handlers in 32-bit Windows programs.",
        "Prevents a fake error handler from being used.",
        "An older attack technique on 32-bit systems may be easier.",
    ),
    "stack_cookies": ProtectionGuide(
        "Stack cookies (security cookie)",
        "Places a secret value on the stack and stops the program if it changes.",
        "Detects a common kind of memory overwrite.",
        "Some memory overwrites may go unnoticed.",
    ),
    "high_entropy_va": ProtectionGuide(
        "High Entropy VA (wider address randomization)",
        "Gives 64-bit programs a much larger range of random addresses.",
        "Makes guessing an address far less practical.",
        "Randomization still works, but with fewer possible positions.",
    ),
    "cet_compatibility": ProtectionGuide(
        "CET (hardware shadow stack)",
        "Lets newer processors verify that functions return to the right place.",
        "Defends against attacks that reuse existing code.",
        "This hardware check may not be used for the program.",
    ),
    "pie": ProtectionGuide(
        "PIE (position-independent executable)",
        "Lets the program be loaded anywhere in memory.",
        "Address randomization needs it to cover the main program.",
        "The main program always sits at a known address.",
    ),
    "nx_stack": ProtectionGuide(
        "NX stack (non-executable stack)",
        "Stops the program's working memory from being run as code.",
        "Blocks a classic way of injecting instructions.",
        "Data placed on the stack might be allowed to run.",
    ),
    "relro": ProtectionGuide(
        "RELRO (read-only relocations)",
        "Locks internal address tables after the program starts.",
        "Stops those tables from being changed to redirect the program.",
        "The tables may stay writable while the program runs.",
    ),
    "stack_canaries": ProtectionGuide(
        "Stack canaries",
        "Places a secret value on the stack and stops the program if it changes.",
        "Detects a common kind of memory overwrite.",
        "Some memory overwrites may go unnoticed.",
    ),
    "rpath": ProtectionGuide(
        "RPATH (built-in library search path)",
        "A folder list inside the file, searched first for shared libraries. This is a "
        "setting to check, not a protection.",
        "A badly chosen folder could supply the wrong library.",
        "Having no entry is normal and usually preferable.",
    ),
    "runpath": ProtectionGuide(
        "RUNPATH (built-in library search path)",
        "A newer form of RPATH. This is a setting to check, not a protection.",
        "A badly chosen folder could supply the wrong library.",
        "Having no entry is normal and usually preferable.",
    ),
    "w_x_segments": ProtectionGuide(
        "Separation of writable and executable memory",
        "Checks that no loaded area can be both changed and run.",
        "Injected code needs an area that is both.",
        "At least one area could be changed and then run.",
    ),
}

_PROTECTION_STATUS: dict[str, tuple[str, str]] = {
    "enabled": ("Enabled", "good"),
    "disabled": ("Disabled", "high"),
    "partial": ("Partial", "medium"),
    "not_present": ("Not found", "medium"),
    "not_applicable": ("Not applicable", "neutral"),
    "unknown": ("Unknown", "neutral"),
}
_PROTECTION_STATUS_OVERRIDES: dict[tuple[str, str], tuple[str, str]] = {
    ("rpath", "enabled"): ("Path present", "medium"),
    ("rpath", "not_present"): ("No path set", "good"),
    ("runpath", "enabled"): ("Path present", "medium"),
    ("runpath", "not_present"): ("No path set", "good"),
    ("w_x_segments", "enabled"): ("Separated", "good"),
    ("w_x_segments", "disabled"): ("Not separated", "high"),
    ("stack_canaries", "partial"): ("Indicator found", "good"),
    ("stack_cookies", "partial"): ("Indicator found", "good"),
    ("nx_stack", "not_present"): ("Not declared", "medium"),
}


def protection_status(name: str, status: str) -> tuple[str, str]:
    """Return a display label and tone without changing the Module 4 status."""
    return _PROTECTION_STATUS_OVERRIDES.get(
        (name, status), _PROTECTION_STATUS.get(status, ("Unknown", "neutral"))
    )


# --- File identification ------------------------------------------------------
FORMAT_TEXT: dict[str, tuple[str, str]] = {
    "PE": (
        "Windows (Portable Executable)",
        "PE stands for Portable Executable. It is the standard layout for Windows "
        "programs (.exe), shared libraries (.dll) and drivers (.sys). Think of it as a "
        "labelled box: the label tells Windows what is inside and how to load it.",
    ),
    "ELF": (
        "Linux and Unix-like systems (ELF)",
        "ELF stands for Executable and Linkable Format. It is the standard layout for "
        "programs and shared libraries on Linux and many Unix-like systems. Think of it "
        "as a labelled box: the label tells the system what is inside and how to load "
        "it.",
    ),
}

ARCHITECTURES: dict[str, str] = {
    "x86": "x86 (32-bit Intel and AMD processors)",
    "x86_64": "x86-64 (64-bit Intel and AMD processors)",
    "x64": "x86-64 (64-bit Intel and AMD processors)",
    "ARM": "ARM (32-bit)",
    "ARM64": "ARM64 (64-bit)",
}

SECTION_PURPOSE: dict[str, str] = {
    ".text": "Program code",
    ".init": "Start-up code",
    ".fini": "Shut-down code",
    ".plt": "Links to shared functions",
    ".data": "Changeable data",
    ".rdata": "Read-only data",
    ".rodata": "Read-only data",
    ".bss": "Space for data set at run time",
    ".rsrc": "Icons, dialogs and other resources",
    ".reloc": "Address adjustment data",
    ".idata": "Import list",
    ".edata": "Export list",
    ".pdata": "Error-handling data",
    ".xdata": "Error-handling data",
    ".tls": "Per-thread data",
    ".CRT": "C runtime start-up data",
    ".dynamic": "Dynamic linking data",
    ".dynsym": "Dynamic symbol list",
    ".dynstr": "Dynamic symbol names",
    ".symtab": "Symbol list",
    ".strtab": "Symbol names",
    ".shstrtab": "Section names",
    ".got": "Address table",
    ".interp": "Loader name",
    ".comment": "Compiler information",
    ".eh_frame": "Error-handling data",
}


def section_purpose(name: str) -> str:
    """Describe a conventional section name; names are conventions, not proof."""
    if name in SECTION_PURPOSE:
        return SECTION_PURPOSE[name]
    if name.startswith(".debug"):
        return "Debugging data"
    base = "." + name.lstrip(".").split(".", 1)[0] if name.startswith(".") else name
    return SECTION_PURPOSE.get(base, "No standard meaning")


# --- Display-only grouping of imports and strings -----------------------------
_IMPORT_GROUPS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Starting programs", "Launch commands or other programs",
     re.compile(r"^(system|_?popen|exec[lv]\w*|fork|vfork|posix_spawn\w*|winexec|"
                r"shellexecute\w*|createprocess\w*)$", re.I)),
    ("Network", "Communicate with other computers",
     re.compile(r"^(socket|connect|bind|listen|accept|send|sendto|recv|recvfrom|"
                r"gethostby\w+|getaddrinfo|wsa\w+|internet\w+|winhttp\w+|http\w+|"
                r"urldownload\w+|inet_\w+)$", re.I)),
    ("Registry", "Read or change Windows settings",
     re.compile(r"^(reg(open|query|set|create|delete|close|enum)\w*)$", re.I)),
    ("Cryptography", "Encrypt, decrypt or fingerprint data",
     re.compile(r"^(crypt\w+|bcrypt\w+|ncrypt\w+|evp_\w+|aes_\w+|sha\d+\w*|md5\w*)$", re.I)),
    ("Memory", "Reserve, copy or protect memory",
     re.compile(r"^(virtual\w+|heap\w+|mem(cpy|move|set|cmp)|malloc|calloc|realloc|free|"
                r"mmap|mprotect|munmap|local(alloc|free)|global(alloc|free))$", re.I)),
    ("Files", "Open, read or write files",
     re.compile(r"^(createfile\w*|readfile|writefile|deletefile\w*|findfirst\w*|findnext\w*|"
                r"getfile\w*|setfile\w*|f?open(64)?|f?close|f?read|f?write|fseek|ftell|"
                r"unlink|stat|getmodulefilename\w*|copyfile\w*|movefile\w*)$", re.I)),
    ("Text handling", "Copy, compare, format or print text",
     re.compile(r"^(_*(str|wcs)\w+|_*v?f?s?n?w?printf\w*|__\w*printf\w*|f?puts|f?putc|"
                r"putchar|f?gets|_*(iso\w+_)?s?f?scanf|multibytetowidechar|"
                r"widechartomultibyte)$", re.I)),
    ("Program control", "Start, stop, time or coordinate the program",
     re.compile(r"^(_*exit|_*c?exit|abort|atexit|signal|sleep|_*libc_start_main|"
                r"_*initterm\w*|_*getmainargs|get(current|process|module|proc|start|"
                r"system|tick|last)\w*|loadlibrary\w*|freelibrary|exitprocess|"
                r"terminateprocess|(enter|leave|initialize|delete)criticalsection\w*|"
                r"waitfor\w+|createthread|tls\w+|queryperformance\w+|"
                r"(set)?unhandledexceptionfilter|setlasterror|__stack_chk_fail)$", re.I)),
)
OTHER_IMPORTS = ("Other", "Functions outside the groups above")


def import_group(name: str) -> tuple[str, str]:
    """Group an imported name for readability only; this is not a finding."""
    bare = re.sub(r"^__imp_+", "", name)
    for label, meaning, pattern in _IMPORT_GROUPS:
        if pattern.fullmatch(bare):
            return label, meaning
    return OTHER_IMPORTS


_STRING_GROUPS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Web address", re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]{4,}", re.I)),
    ("Windows registry path", re.compile(r"\b(?:HKEY_|HKLM\\|HKCU\\|SOFTWARE\\)", re.I)),
    ("File or folder path",
     re.compile(r"(?:\b[A-Za-z]:\\\w|^\.{0,2}/(?:[\w.+-]+/)+[\w.+-]*$)")),
    ("Library or program name",
     re.compile(r"^[\w.+-]+\.(?:dll|exe|sys|so(?:\.\d+)*)$", re.I)),
    ("Readable message",
     re.compile(r"^(?=(?:.*[A-Za-z]{2,}){2})[A-Za-z0-9%\[(\"'*=-][^{}\\^`~|]*\s[^{}\\^`~|]*$")),
)


def string_group(text: str) -> str | None:
    """Pick out strings a reader is likely to recognise; purely presentational."""
    candidate = text.strip()
    for label, pattern in _STRING_GROUPS:
        if pattern.search(candidate):
            return label
    return None


METHOD_STEPS: tuple[tuple[str, str], ...] = (
    ("1. Upload", "Checks the file type, records the name and stores the file."),
    ("2. Static analysis", "Extracts text, imported functions, sections and entropy."),
    ("3. Reverse engineering", "Decodes instructions, finds functions and, when Ghidra is "
     "available, produces pseudocode."),
    ("4. Security protections", "Reads the safety settings stored in the file."),
    ("5. Vulnerability intelligence", "Compares the evidence with fixed rules, then assigns "
     "severity, confidence and the overall risk."),
    ("6. Dashboard", "Shows the results and starts this report."),
    ("7. Reporting", "Explains the results. It adds no findings or scores of its own."),
)


# --- Glossary -----------------------------------------------------------------
@dataclass(frozen=True)
class GlossaryTerm:
    term: str
    meaning: str
    formats: tuple[str, ...] = ("PE", "ELF")


GLOSSARY: tuple[GlossaryTerm, ...] = (
    GlossaryTerm("ASLR", "Address space layout randomization. Loads programs at "
                 "unpredictable memory addresses so attackers cannot rely on fixed "
                 "locations."),
    GlossaryTerm("Binary", "A compiled program or library stored as machine code, such as "
                 "an .exe file."),
    GlossaryTerm("CFG", "Control Flow Guard. A Windows feature that checks where a program "
                 "jumps when it decides at run time.", ("PE",)),
    GlossaryTerm("Confidence score", "How sure BinaryLens is that the observation is "
                 "accurate, from 0 to 95 percent. It is not the chance of being attacked."),
    GlossaryTerm("CWE", "Common Weakness Enumeration. A public catalogue that gives each "
                 "type of software weakness a standard number."),
    GlossaryTerm("DEP / NX", "Data execution prevention, or no-execute. Stops memory that "
                 "holds data from being run as code."),
    GlossaryTerm("Disassembly", "Translating machine code back into short, readable "
                 "processor instructions."),
    GlossaryTerm("ELF", "Executable and Linkable Format. The standard program format on "
                 "Linux.", ("ELF",)),
    GlossaryTerm("Entropy", "A measure of how mixed or random data looks, from 0 (all the "
                 "same) to 8 (fully mixed)."),
    GlossaryTerm("Exploit", "A technique that turns a weakness into unwanted behaviour."),
    GlossaryTerm("Function", "A named or numbered block of code that does one job."),
    GlossaryTerm("Ghidra", "A free reverse-engineering tool that BinaryLens can use to "
                 "produce pseudocode."),
    GlossaryTerm("Imported function", "A ready-made function the program borrows from the "
                 "operating system or a shared library."),
    GlossaryTerm("PE", "Portable Executable. The standard program format on Windows.",
                 ("PE",)),
    GlossaryTerm("PIE", "Position-independent executable. A program that can be loaded at "
                 "any memory address.", ("ELF",)),
    GlossaryTerm("Pseudocode", "An approximate, human-readable reconstruction of a "
                 "program's code."),
    GlossaryTerm("RELRO", "Relocation read-only. Locks address tables after a Linux "
                 "program starts.", ("ELF",)),
    GlossaryTerm("Reverse engineering", "Studying a finished program to learn how it works "
                 "without its source code."),
    GlossaryTerm("RPATH / RUNPATH", "Folder lists inside a Linux program that say where to "
                 "look for libraries.", ("ELF",)),
    GlossaryTerm("SafeSEH", "A list of approved error handlers in 32-bit Windows "
                 "programs.", ("PE",)),
    GlossaryTerm("Section", "A named part of a program file, for example for code or "
                 "data."),
    GlossaryTerm("Severity", "How serious a finding could be, from Informational to "
                 "Critical."),
    GlossaryTerm("SHA-256", "A digital fingerprint. If even one byte of a file changes, its "
                 "SHA-256 value changes completely."),
    GlossaryTerm("Stack", "Short-term working memory that a program uses while it runs."),
    GlossaryTerm("Stack canary / cookie", "A secret value that reveals when stack memory "
                 "has been overwritten."),
    GlossaryTerm("Static analysis", "Examining a file without running it."),
    GlossaryTerm("Symbol", "A name stored in a program for a function or piece of data."),
)

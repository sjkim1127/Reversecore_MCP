# Reversecore MCP Tool Catalog (196 Tools)

> **Single Source of Truth**: This document is automatically generated from the FastMCP runtime
> tool registry by `scripts/generate_tool_catalog.py`. Do not edit manually.

Reversecore MCP exposes **196 production-grade security analysis tools** and **11 dynamic resource templates** via the Model Context Protocol (MCP).

---

## 🧭 Tool Profiles Overview

To optimize LLM context usage and minimize token consumption, tools are organized into modular profiles via `REVERSECORE_PROFILE`:

| Profile | Tools | Primary Focus | Included Plugins |
|---|:---:|---|---|
| `full` | **154** | Complete All-in-One Suite (Default) | All plugins |
| `static` | **100** | Reverse Engineering & Decompilation | `analysis`, `common`, `radare2`, `report`, `server` |
| `vuln-research` | **106** | Vulnerability Hunting & Exploitation | `analysis`, `source_auditor`, `cve_hunter`, `radare2`, `common`, `report`, `server` |
| `malware` | **68** | Threat Triage & Malware Analysis | `analysis`, `common`, `malware`, `deobfuscation`, `report`, `server` |
| `forensics` | **57** | Digital & Memory Forensics | `forensics`, `memory`, `common`, `report`, `server` |

📊 *For empirical context token savings, cold-start latency, and memory benchmarks across profiles, see [Profile Footprint Benchmark](benchmarks/profile_footprint.md).*

---

## 📦 Plugin Summary

| Domain | Plugin Name | Tools | Description |
|---|---|:---:|---|
| 🔍 Static Analysis & Inspection | `analysis_tools` | **37** | Binary Headers, Formats, Capabilities & Strings |
| 📜 Source Code Auditing | `source_auditor` | **1** | AST & Regex Pattern Analysis for Python/C/C++ |
| ⚙️ Radare2 & Decompilation | `radare2_mcp_tools` | **47** | Disassembly, CFG, Ghidra Decompiler & ESIL Emulation |
| 🦠 Malware Analysis & Threat Hunting | `malware_tools` | **11** | YARA Detection, Anti-Analysis, Packer & Vaccine Engines |
| 🧩 Automated Deobfuscation | `deobfuscation_tools` | **4** | String Decryption, API Hashing & Dead Code Removal |
| [Crypto] Cryptographic Analysis & Key Extraction | `crypto_tools` | **2** | FindCrypt Constant Scanning & Dynamic Hook Key Extraction |
| 🎯 Vulnerability Research & CVE Hunting | `cve_hunter_tools` | **5** | ASan Crash Triage, Fuzz Harness Synthesis & PoC Minimization |
| 🔬 Digital Forensics | `forensics_tools` | **22** | Memory (Volatility), Network (PCAP), Disk & Artifacts |
| 🧠 Process & Memory Utilities | `memory_tools` | **11** | Live Memory Inspection, Patterns & Hex Dumps |
| 🛠️ Common Binary Utilities | `common_tools` | **34** | File Operations, Hashing, Patch Explanations & Assembly |
| 🖥️ Server Lifecycle & State | `server_tools` | **2** | Server Status, Health & Memory Cache Management |
| 📋 Reporting & MITRE ATT&CK | `report_tools` | **14** | Session Reports, MITRE Mapping, SIGMA & VEX Generation |
| ⚡ Dynamic Analysis & OS Sandbox | `dynamic_tools` | **5** | Execution Tracing, Crash Signals, Syscalls & Runtime Memory Dumps |
| ⏳ Task Queue & Async Jobs | `core_task_queue` | **1** | Background Job Status & Result Retrieval |
| **Total** | — | **196** | **Complete Reversecore MCP Suite** |

---

## 🛠️ Complete Tool Reference

### 🔍 Static Analysis & Inspection (`analysis_tools` — 37 tools)

*Binary Headers, Formats, Capabilities & Strings*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 1 | `analyze_patch_diff_auto` | Automatically infer vulnerabilities from binary patch differences. | `file_path_old` (string, req), `file_path_new` (string, req), `top_functions` (integer), `auto_infer_vuln` (boolean), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 2 | `analyze_variant_changes` | Analyze structural changes between two binary variants (Lineage Mapper). | `file_path_a` (string, req), `file_path_b` (string, req), `top_n` (integer), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 3 | `apply_transferred_annotation` | Accept or reject a suggested transferred annotation. | `transfer_id` (integer, req), `verified` (boolean) | `static`, `malware`, `vuln-research` |
| 4 | `detect_packer` | Detect packer, compiler, and protector using Shannon entropy, section heuristics, and signature matching. | `file_path` (string, req) | `static`, `malware`, `vuln-research` |
| 5 | `detect_packer_deep` | Deep scan combining block-level entropy, overlay analysis, section anomaly heuristics, and full signature scanning. | `file_path` (string, req) | `static`, `malware`, `vuln-research` |
| 6 | `diff_binaries` | Compare two binary files to identify code changes and modifications. | `file_path_a` (string, req), `file_path_b` (string, req), `function_name` (string), `page` (integer), `page_size` (integer), `top_n` (integer), `max_output_size` (integer), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 7 | `emulate_binary` | Emulate the execution of a binary using the Qiling framework. | `file_path` (string, req), `start_address` (string), `end_address` (string), `registers` (object), `stack_inputs` (array), `mock_files` (object), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 8 | `export_analysis_cache` | Export decompilation cache for a specific binary to a JSON file. | `file_path` (string, req), `output_name` (string) | `static`, `malware`, `vuln-research` |
| 9 | `extract_rtti_info` | Extract RTTI (Run-Time Type Information) from C++ binaries. | `file_path` (string, req), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 10 | `generate_advanced_yara_rule` | Generate an advanced YARA rule based on radare2 disassembly opcodes. | `file_path` (string, req), `address` (string, req), `rule_name` (string), `num_instructions` (integer), `mask_operands` (boolean), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 11 | `generate_enhanced_yara_rule` | Generate an enhanced YARA rule with structural conditions to reduce false positives. | `file_path` (string, req), `rule_name` (string, req), `strings` (array, req), `imports` (array), `file_type` (string), `min_filesize` (integer), `max_filesize` (integer), `section_names` (array), `entry_point_pattern` (string), `description` (string), `author` (string), `min_string_matches` (integer), `tags` (array) | `static`, `malware`, `vuln-research` |
| 12 | `generate_fuzzing_harness` | Generate a dynamic fuzzing harness (Qiling + AFL++) for a vulnerable function. | `file_path` (string, req), `target_function_or_addr` (string, req), `fuzzer_type` (string), `save_to_workspace` (boolean) | `static`, `malware`, `vuln-research` |
| 13 | `generate_signature` | Generate a YARA signature from opcode bytes at a specific address. | `file_path` (string, req), `address` (string, req), `length` (integer), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 14 | `generate_yara_rule` | Generate a YARA rule from function bytes. | `file_path` (string, req), `function_address` (string, req), `rule_name` (string), `byte_length` (integer), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 15 | `import_analysis_cache` | Import a decompilation cache from a portable .rcpack JSON file. | `pack_path` (string, req), `target_file_path` (string), `dry_run` (boolean) | `static`, `malware`, `vuln-research` |
| 16 | `inspect_electron_asar` | Inspect, audit, and optionally unpack an Electron `.asar` application archive. | `file_path` (string, req), `extract_path` (string), `search_pattern` (string), `detail` (string) | `static`, `malware`, `vuln-research` |
| 17 | `inspect_go_rust_binary` | Recover compiler metadata, stripped symbols, and dependencies from Go and Rust binaries. | `file_path` (string, req), `detail` (string), `limit` (integer) | `static`, `malware`, `vuln-research` |
| 18 | `inspect_unity_il2cpp` | Parse Unity IL2CPP ``global-metadata.dat`` and optional ``libil2cpp.so`` / ``GameAssembly.dll``. | `metadata_path` (string, req), `binary_path` (string), `detail` (string), `limit` (integer) | `static`, `malware`, `vuln-research` |
| 19 | `match_functions_across_binaries` | Match functions across two binary files using identity signals and CFG metrics. | `file_path_a` (string, req), `file_path_b` (string, req), `min_confidence` (number), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 20 | `match_libraries` | Match and filter known library functions to focus on user code. | `file_path` (string, req), `signature_db` (string), `max_output_size` (integer), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 21 | `parse_binary_with_lief` | Parse binary metadata using LIEF and return structured results. | `file_path` (string, req), `format` (string) | `static`, `malware`, `vuln-research` |
| 22 | `patch_diff_1day` | Analyze patch differences for 1-day vulnerability analysis. | `file_path_a` (string, req), `file_path_b` (string, req), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 23 | `reconstruct_feature_code` | Reconstruct a compiled binary function into clean modern code and check it. | `file_path` (string, req), `address_or_symbol` (string, req), `target_language` (string), `test_inputs` (array), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 24 | `review_transferred_annotations` | List transferred annotations, bookmarks, and findings for a binary. | `file_path` (string, req), `status` (string), `limit` (integer), `offset` (integer) | `static`, `malware`, `vuln-research` |
| 25 | `run_binwalk` | Analyze binaries for embedded content using binwalk's signature scan. | `file_path` (string, req), `depth` (integer), `max_output_size` (integer), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 26 | `run_binwalk_extract` | Extract embedded files and file systems from a binary using binwalk. | `file_path` (string, req), `output_dir` (string), `matryoshka` (boolean), `depth` (integer), `max_output_size` (integer), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 27 | `run_capa` | Analyze binary capabilities using CAPA (Mandiant FLARE). | `file_path` (string, req), `output_format` (string) | `static`, `malware`, `vuln-research` |
| 28 | `run_capa_quick` | Quick CAPA scan returning only high-risk capabilities. | `file_path` (string, req) | `static`, `malware`, `vuln-research` |
| 29 | `run_fuzzing_campaign` | Run a real AFL++ fuzzing campaign and automatically triage all crashes. | `file_path` (string, req), `timeout_seconds` (integer), `seed_corpus` (string), `use_stdin` (boolean), `max_crashes_to_triage` (integer), `afl_extra_args` (string), `target_function_or_addr` (string), `fuzzer_type` (string) | `static`, `malware`, `vuln-research` |
| 30 | `run_strings` | Extract printable strings using the ``strings`` CLI. | `file_path` (string, req), `min_length` (integer), `max_output_size` (integer), `timeout` (integer), `run_async` (boolean), `_bypass_queue` (boolean) | `static`, `malware`, `vuln-research` |
| 31 | `scan_for_versions` | Extract library version strings and CVE clues from a binary. | `file_path` (string, req), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 32 | `taint_trace` | Automatically trace taint paths from user input sources to dangerous sinks. | `file_path` (string, req), `sources` (array), `sinks` (array), `verify_with_angr` (boolean), `max_paths` (integer), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 33 | `transfer_annotations_across_binaries` | Transfer analyst annotations, bookmarks, types, structures, and findings across binaries. | `source_path` (string, req), `target_path` (string, req), `auto_apply_exact` (boolean), `case_id` (string), `min_confidence` (number), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 34 | `triage_crash` | Analyze a crash file against a binary using GDB to determine exploitability. | `binary_path` (string, req), `crash_file` (string, req), `use_stdin` (boolean), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 35 | `verify_path_and_get_args` | Run symbolic execution using angr to verify path reachability and extract inputs. | `file_path` (string, req), `target_addr` (string, req), `start_addr` (string), `avoid_addrs` (array), `source_addr` (string), `source_api` (string), `sink_api` (string), `check_taint` (boolean), `timeout` (integer) | `static`, `malware`, `vuln-research` |
| 36 | `verify_string_references` | Verify whether extracted strings are actually referenced by executable code. | `file_path` (string, req), `strings` (array), `addresses` (array), `include_context` (boolean), `limit` (integer) | `static`, `malware`, `vuln-research` |
| 37 | `vt_lookup` | Look up IOC reputation using the VirusTotal API v3. | `iocs` (array, req), `api_key` (string) | `static`, `malware`, `vuln-research` |

---

### 📜 Source Code Auditing (`source_auditor` — 1 tools)

*AST & Regex Pattern Analysis for Python/C/C++*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 38 | `audit_source_code` | Perform a security audit on a source code file (SAST). | `file_path` (string, req), `language` (string) | `vuln-research` |

---

### ⚙️ Radare2 & Decompilation (`radare2_mcp_tools` — 47 tools)

*Disassembly, CFG, Ghidra Decompiler & ESIL Emulation*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 39 | `Radare2_analyze` | Run binary analysis with optional depth level. | `file_path` (string, req), `level` (integer), `arch` (string), `bits` (integer) | `static`, `vuln-research` |
| 40 | `Radare2_calculate` | Evaluate a math expression using radare2's number parser. | `file_path` (string, req), `expression` (string, req) | `static`, `vuln-research` |
| 41 | `Radare2_close_file` | Close the currently open radare2 session for a file. | `file_path` (string, req) | `static`, `vuln-research` |
| 42 | `Radare2_decompile_function` | Show C-like pseudocode of the function at the given address. | `file_path` (string, req), `address` (string, req), `line_offset` (integer), `max_lines` (integer), `cursor` (string), `page_size` (integer), `detail` (string) | `static`, `vuln-research` |
| 43 | `Radare2_disassemble` | Disassemble a specific number of instructions from an address. | `file_path` (string, req), `address` (string, req), `num_instructions` (integer), `detail` (string) | `static`, `vuln-research` |
| 44 | `Radare2_disassemble_function` | Show assembly listing of the function at the specified address. | `file_path` (string, req), `address` (string, req), `format` (string), `cursor` (string), `page_size` (integer), `detail` (string) | `static`, `vuln-research` |
| 45 | `Radare2_get_current_address` | Show the current seek position and function name. | `file_path` (string, req) | `static`, `vuln-research` |
| 46 | `Radare2_get_function_prototype` | Retrieve the function signature at the specified address. | `file_path` (string, req), `address` (string, req) | `static`, `vuln-research` |
| 47 | `Radare2_list_all_strings` | Scan the entire binary for strings with optional regex filter. | `file_path` (string, req), `filter` (string), `cursor` (string), `page_size` (integer), `detail` (string) | `static`, `vuln-research` |
| 48 | `Radare2_list_classes` | List class names from various languages (C++, ObjC, Swift, Java, Dalvik). | `file_path` (string, req), `filter` (string) | `static`, `vuln-research` |
| 49 | `Radare2_list_decompilers` | Show all available decompiler backends. | `file_path` (string, req) | `static`, `vuln-research` |
| 50 | `Radare2_list_entrypoints` | Display program entrypoints, constructors and main function. | `file_path` (string, req) | `static`, `vuln-research` |
| 51 | `Radare2_list_functions` | List all functions discovered during analysis. | `file_path` (string, req), `only_named` (boolean), `filter` (string) | `static`, `vuln-research` |
| 52 | `Radare2_list_functions_tree` | List functions and their successors (call tree). | `file_path` (string, req) | `static`, `vuln-research` |
| 53 | `Radare2_list_imports` | List imported symbols. | `file_path` (string, req), `filter` (string) | `static`, `vuln-research` |
| 54 | `Radare2_list_libraries` | List all shared libraries linked to the binary. | `file_path` (string, req) | `static`, `vuln-research` |
| 55 | `Radare2_list_methods` | List all methods belonging to the specified class. | `file_path` (string, req), `classname` (string, req) | `static`, `vuln-research` |
| 56 | `Radare2_list_sections` | Display memory sections and segments from the binary. | `file_path` (string, req) | `static`, `vuln-research` |
| 57 | `Radare2_list_strings` | List strings from data sections with optional regex filter. | `file_path` (string, req), `filter` (string), `cursor` (string), `page_size` (integer), `detail` (string) | `static`, `vuln-research` |
| 58 | `Radare2_list_symbols` | Show all symbols (functions, variables, imports) with addresses. | `file_path` (string, req), `filter` (string) | `static`, `vuln-research` |
| 59 | `Radare2_open_file` | Opens a binary file with radare2 for analysis. | `file_path` (string, req), `arch` (string), `bits` (integer) | `static`, `vuln-research` |
| 60 | `Radare2_rename_flag` | Rename a flag (variable or data reference) at the specified address. | `file_path` (string, req), `address` (string, req), `name` (string, req), `new_name` (string, req) | `static`, `vuln-research` |
| 61 | `Radare2_rename_function` | Rename the function at the specified address. | `file_path` (string, req), `address` (string, req), `name` (string, req) | `static`, `vuln-research` |
| 62 | `Radare2_run_command` | Execute a raw radare2 command directly. | `file_path` (string, req), `command` (string, req) | `static`, `vuln-research` |
| 63 | `Radare2_set_comment` | Add a comment at the specified address. | `file_path` (string, req), `address` (string, req), `message` (string, req) | `static`, `vuln-research` |
| 64 | `Radare2_set_function_prototype` | Set the function signature (return type, name, arguments). | `file_path` (string, req), `address` (string, req), `prototype` (string, req) | `static`, `vuln-research` |
| 65 | `Radare2_show_function_details` | Display detailed information about a function. | `file_path` (string, req), `address` (string) | `static`, `vuln-research` |
| 66 | `Radare2_show_headers` | Display binary headers and file information. | `file_path` (string, req) | `static`, `vuln-research` |
| 67 | `Radare2_use_decompiler` | Select which decompiler backend to use. | `file_path` (string, req), `name` (string, req) | `static`, `vuln-research` |
| 68 | `Radare2_xrefs_to` | Find all code references TO the specified address. | `file_path` (string, req), `address` (string, req), `limit` (integer) | `static`, `vuln-research` |
| 69 | `analyze_xrefs` | Analyze cross-references (xrefs) for a specific address using radare2. | `file_path` (string, req), `address` (string, req), `xref_type` (string), `limit` (integer), `timeout` (integer) | `static`, `vuln-research` |
| 70 | `emulate_machine_code` | Emulate machine code execution using radare2 ESIL (Evaluable Strings Intermediate Language). | `file_path` (string, req), `start_address` (string, req), `instructions` (integer), `timeout` (integer) | `static`, `vuln-research` |
| 71 | `generate_function_graph` | Generate a Control Flow Graph (CFG) for a specific function. | `file_path` (string, req), `function_address` (string, req), `format` (string), `timeout` (integer) | `static`, `vuln-research` |
| 72 | `r2_add_bookmark` | Add (or update) an annotated bookmark at a binary address. | `file_path` (string, req), `address` (string, req), `comment` (string, req), `category` (string) | `static`, `vuln-research` |
| 73 | `r2_analyze_function` | Return full metadata for a binary function via radare2. | `file_path` (string, req), `function_address` (string, req), `timeout` (integer) | `static`, `vuln-research` |
| 74 | `r2_create_structure` | Save (or replace) a C struct definition in the annotation DB. | `file_path` (string, req), `name` (string, req), `fields` (array, req) | `static`, `vuln-research` |
| 75 | `r2_decompile` | Decompile a binary function to pseudo-C using the r2ghidra plugin. | `file_path` (string, req), `function_address` (string, req), `line_offset` (integer), `max_lines` (integer), `timeout` (integer), `detail` (string) | `static`, `vuln-research` |
| 76 | `r2_get_call_graph` | Generate a caller/callee call graph for a function. | `file_path` (string, req), `function_address` (string, req), `depth` (integer), `timeout` (integer) | `static`, `vuln-research` |
| 77 | `r2_get_structure` | Retrieve a single saved struct definition by name. | `file_path` (string, req), `name` (string, req) | `static`, `vuln-research` |
| 78 | `r2_list_bookmarks` | List all saved bookmarks / address annotations for a binary. | `file_path` (string, req), `category` (string), `offset` (integer), `limit` (integer) | `static`, `vuln-research` |
| 79 | `r2_list_structures` | List all saved C struct definitions for a binary. | `file_path` (string, req), `offset` (integer), `limit` (integer) | `static`, `vuln-research` |
| 80 | `r2_list_types` | List all custom type definitions saved for a binary. | `file_path` (string, req), `offset` (integer), `limit` (integer) | `static`, `vuln-research` |
| 81 | `r2_read_memory` | Read raw bytes from a binary at a given virtual address. | `file_path` (string, req), `address` (string, req), `size` (integer) | `static`, `vuln-research` |
| 82 | `r2_recover_structures` | List a function's arguments and local variables. | `file_path` (string, req), `function_address` (string, req), `timeout` (integer) | `static`, `vuln-research` |
| 83 | `r2_simulate_patch` | Simulate a byte-level patch at an address and re-decompile. | `file_path` (string, req), `address` (string, req), `patch_bytes` (string, req), `timeout` (integer) | `static`, `vuln-research` |
| 84 | `run_radare2` | Execute vetted radare2 commands for binary triage. | `file_path` (string, req), `r2_command` (string, req), `max_output_size` (integer), `timeout` (integer) | `static`, `vuln-research` |
| 85 | `trace_execution_path` | Trace function calls backwards from a target function (Sink) to find potential execution paths. | `file_path` (string, req), `target_function` (string, req), `max_depth` (integer), `max_paths` (integer), `timeout` (integer), `prioritize_sinks` (boolean) | `static`, `vuln-research` |

---

### 🦠 Malware Analysis & Threat Hunting (`malware_tools` — 11 tools)

*YARA Detection, Anti-Analysis, Packer & Vaccine Engines*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 86 | `adaptive_vaccine` | Generate automated defenses against detected threats. | `threat_report` (object, req), `action` (string), `file_path` (string), `dry_run` (boolean) | `malware` |
| 87 | `analyze_heap_exploit` | Analyze heap corruption crashes and generate exploitation strategies. | `file_path` (string, req), `crash_file` (string), `overflow_size` (integer), `target_object` (string), `glibc_version` (string), `use_stdin_for_crash` (boolean), `simulate_esil` (boolean) | `malware` |
| 88 | `autonomous_vuln_hunt` | Fully autonomous end-to-end vulnerability discovery and exploit generation. | `file_path` (string, req), `max_functions` (integer), `timeout_per_function` (integer), `objective` (string), `auto_poc` (boolean), `auto_rop` (boolean), `severity_filter` (string), `enable_taint` (boolean), `enable_fuzzing` (boolean), `fuzzing_timeout` (integer) | `malware` |
| 89 | `build_rop_chain` | Automatically build a Return-Oriented Programming (ROP) exploit chain. | `file_path` (string, req), `objective` (string), `libc_path` (string), `offset` (integer), `libc_base` (string) | `malware` |
| 90 | `detect_anti_analysis` | Detect anti-debugging, timing anomalies, hypervisor/anti-VM, and opaque conditionals. | `file_path` (string, req), `focus_functions` (array), `verify_with_esil` (boolean), `timeout` (integer) | `malware` |
| 91 | `dormant_detector` | Detect hidden malicious behaviors using static analysis + emulation. | `file_path` (string, req), `focus_function` (string), `hypothesis` (object), `timeout` (integer) | `malware` |
| 92 | `extract_iocs` | Extract Indicators of Compromise (IOCs) from text or file using regex. | `text` (string), `file_path` (string), `extract_ips` (boolean), `extract_urls` (boolean), `extract_emails` (boolean), `extract_bitcoin` (boolean), `extract_hashes` (boolean), `extract_others` (boolean), `limit` (integer) | `malware` |
| 93 | `generate_poc_exploit` | Generate and verify a pwntools proof-of-concept exploit script. | `file_path` (string, req), `vulnerability_class` (string), `concrete_input` (string), `crash_offset` (integer) | `malware` |
| 94 | `packer_fingerprint` | Deep fingerprinting of binary packers, cryptors, protectors, and compilers. | `file_path` (string, req), `timeout` (integer) | `malware` |
| 95 | `run_yara` | Scan binaries against YARA rules via ``yara-python`` with modular namespace support. | `file_path` (string, req), `rule_file` (string), `category` (string), `timeout` (integer), `run_async` (boolean), `_bypass_queue` (boolean) | `malware` |
| 96 | `vulnerability_hunter` | Automated vulnerability discovery combining multiple analysis techniques. | `file_path` (string, req), `max_depth` (integer), `severity_filter` (string), `generate_yara` (boolean), `timeout` (integer), `use_symbolic_execution` (boolean), `auto_dynamic_verify` (boolean), `run_async` (boolean), `target_functions` (array), `_bypass_queue` (boolean) | `malware` |

---

### 🧩 Automated Deobfuscation (`deobfuscation_tools` — 4 tools)

*String Decryption, API Hashing & Dead Code Removal*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 97 | `deobfuscate_strings` | Recover dynamically constructed stack strings and emulated loop strings in a binary. | `file_path` (string, req), `function_address` (string), `timeout` (integer) | `malware` |
| 98 | `eliminate_dead_code` | Analyze opaque predicates and identify unreachable basic blocks in a function CFG. | `file_path` (string, req), `function_address` (string), `timeout` (integer) | `malware` |
| 99 | `resolve_api_hashes` | Detect dynamic PEB/TEB walking and resolve 32-bit API hashes to Windows export symbols. | `file_path` (string, req), `algorithm` (string), `custom_hashes` (object), `timeout` (integer) | `malware` |
| 100 | `run_deobfuscation_pipeline` | Run all deobfuscation engines concurrently and assemble a unified intelligence report. | `file_path` (string, req), `options` (object), `timeout` (integer) | `malware` |

---

### [Crypto] Cryptographic Analysis & Key Extraction (`crypto_tools` — 2 tools)

*FindCrypt Constant Scanning & Dynamic Hook Key Extraction*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 101 | `extract_crypto_keys_dynamic` | Extract runtime cryptographic keys, IVs, and buffers using API hooking. | `file_path` (string), `arguments` (array or string), `stdin_input` (string), `timeout` (integer), `compile_only` (boolean) | `malware` |
| 102 | `scan_crypto_constants` | Scan a binary file for cryptographic constants, S-Boxes, and encoding tables. | `file_path` (string, req), `include_custom_base64` (boolean), `max_matches` (integer) | `malware` |

---

### 🎯 Vulnerability Research & CVE Hunting (`cve_hunter_tools` — 5 tools)

*ASan Crash Triage, Fuzz Harness Synthesis & PoC Minimization*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 103 | `cve_fuzz_target` | Execute hybrid fuzzing campaign with Sanitizer tracking and angr concolic seed solver. | `target_binary_path` (string, req), `corpus_dir` (string), `dictionary_path` (string), `max_total_time_seconds` (integer), `enable_angr_concolic` (boolean), `timeout` (integer) | `vuln-research` |
| 104 | `cve_minimize_poc` | Minimize crash testcase payload via delta-debugging and generate standalone PoC scripts. | `binary_path` (string, req), `crash_input_path` (string, req), `target_function` (string), `timeout` (integer) | `vuln-research` |
| 105 | `cve_synthesize_harness` | Synthesize LibFuzzer/AFL++ C/C++ test harness and format dictionary (.dict) for target parser. | `header_or_binary_path` (string, req), `sample_file_path` (string), `target_function` (string), `timeout` (integer) | `vuln-research` |
| 106 | `cve_triage_crash` | Triage AddressSanitizer/UBSan/libFuzzer crash log; CWE and CVSS v3.1 when mapped. | `crash_log_or_text` (string, req), `timeout` (integer) | `vuln-research` |
| 107 | `hunt_cve_vulnerabilities` | Run one-click CVE hunting against a compiled LibFuzzer target executable. | `target_path` (string, req), `sample_file_path` (string), `options` (object), `timeout` (integer) | `vuln-research` |

---

### 🔬 Digital Forensics (`forensics_tools` — 22 tools)

*Memory (Volatility), Network (PCAP), Disk & Artifacts*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 108 | `artifact_collect` | Collect and normalize forensic artifacts from analysis results. | `artifacts` (array, req), `artifact_type` (string), `source` (string) | `forensics` |
| 109 | `artifact_correlate_ioc` | Correlate collected forensic artifacts against IoC patterns. | `artifacts` (array, req), `check_ips` (boolean), `check_domains` (boolean), `check_hashes` (boolean) | `forensics` |
| 110 | `artifact_generate_yara` | Auto-generate YARA rules from collected forensic artifacts. | `artifacts` (array, req), `rule_name` (string), `output_path` (string) | `forensics` |
| 111 | `artifact_report` | Export a comprehensive forensics investigation report. | `artifacts` (array, req), `case_name` (string), `analyst` (string), `include_yara` (boolean), `output_path` (string) | `forensics` |
| 112 | `artifact_timeline` | Build a chronological event timeline from multi-source forensic artifacts. | `artifacts` (array, req), `sort_order` (string) | `forensics` |
| 113 | `disk_analyze_mft` | Analyze the NTFS Master File Table (MFT) for file timeline and metadata. | `image_path` (string, req), `offset` (integer), `limit` (integer) | `forensics` |
| 114 | `disk_extract_file` | Extract a live (non-deleted) file from a disk image by inode number. | `image_path` (string, req), `inode` (string, req), `output_path` (string, req), `offset` (integer) | `forensics` |
| 115 | `disk_hash_verify` | Compute and verify the integrity hash of a disk image or recovered file. | `image_path` (string, req), `expected_hash` (string), `algorithm` (string) | `forensics` |
| 116 | `disk_list_files` | List all files and directories in a disk/filesystem image. | `image_path` (string, req), `directory` (string), `include_deleted` (boolean), `offset` (integer), `recursive` (boolean), `limit` (integer) | `forensics` |
| 117 | `disk_list_partition` | List partition layout of a disk image using Sleuth Kit mmls. | `image_path` (string, req) | `forensics` |
| 118 | `disk_recover_deleted` | Recover a deleted file from a disk/filesystem image by inode number. | `image_path` (string, req), `inode` (string, req), `output_path` (string, req), `offset` (integer) | `forensics` |
| 119 | `memory_analyze` | Run a Volatility3 plugin against a memory dump file. | `dump_path` (string, req), `plugin` (string), `symbol_path` (string), `extra_args` (string), `_bypass_queue` (boolean) | `forensics` |
| 120 | `memory_detect_injections` | Detect Windows process injection using the Volatility3 windows.malfind plugin. | `dump_path` (string, req), `_bypass_queue` (boolean) | `forensics` |
| 121 | `memory_dump_module` | Dump a Windows module or DLL from a memory dump via Volatility3. | `dump_path` (string, req), `process_name` (string, req), `module_name` (string), `output_dir` (string) | `forensics` |
| 122 | `memory_extract_strings` | Extract ASCII and UTF-16LE strings from a memory dump. | `dump_path` (string, req), `min_length` (integer), `limit` (integer), `detail` (string) | `forensics` |
| 123 | `memory_list_processes` | List Windows processes from a memory dump. | `dump_path` (string, req), `include_hidden` (boolean) | `forensics` |
| 124 | `memory_list_symbols` | List the Volatility3 symbol tables available to the server. | `dump_path` (string, req) | `forensics` |
| 125 | `pcap_analyze` | Summarize sessions, protocols, and packet statistics from a PCAP file. | `pcap_path` (string, req), `max_packets` (integer) | `forensics` |
| 126 | `pcap_extract_c2` | Detect potential C2 traffic patterns in a PCAP capture. | `pcap_path` (string, req), `beacon_threshold_sec` (integer), `max_packets` (integer) | `forensics` |
| 127 | `pcap_extract_dns` | Extract DNS queries and responses from a PCAP capture. | `pcap_path` (string, req), `include_responses` (boolean), `max_packets` (integer) | `forensics` |
| 128 | `pcap_list_connections` | List all unique IP/port connections observed in a PCAP capture. | `pcap_path` (string, req), `protocol` (string), `max_packets` (integer) | `forensics` |
| 129 | `pcap_reconstruct_stream` | Reconstruct TCP stream payload from a PCAP capture. | `pcap_path` (string, req), `src_ip` (string, req), `dst_ip` (string, req), `dst_port` (integer, req), `max_packets` (integer), `max_bytes` (integer), `src_port` (integer) | `forensics` |

---

### 🧠 Process & Memory Utilities (`memory_tools` — 11 tools)

*Live Memory Inspection, Patterns & Hex Dumps*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 130 | `complete_memory_session` | Mark an analysis session as completed with a summary. | `session_id` (string, req), `summary` (string, req) | `forensics` |
| 131 | `create_memory_session` | Create a new memory session to store memories. | `name` (string, req), `binary_name` (string), `binary_path` (string) | `forensics` |
| 132 | `find_similar_patterns` | Find similar patterns from previous analyses. | `pattern_signature` (string, req), `pattern_type` (string), `current_session_id` (string), `limit` (integer) | `forensics` |
| 133 | `get_memory_session_detail` | Get complete details and context for a specific session. | `session_id` (string, req) | `forensics` |
| 134 | `get_relevant_context` | Get relevant context from past analyses for current work. | `description` (string, req), `current_session_id` (string), `limit` (integer) | `forensics` |
| 135 | `list_memory_sessions` | List all analysis sessions with timestamps and status. | `status` (string), `limit` (integer) | `forensics` |
| 136 | `recall_memory_item` | Search and recall memories from past analyses. | `query` (string, req), `session_id` (string), `memory_type` (string), `limit` (integer) | `forensics` |
| 137 | `resume_memory_session` | Resume a previous analysis session with full context restoration. | `session_id` (string), `binary_name` (string) | `forensics` |
| 138 | `save_memory_item` | Save important information to long-term memory. | `session_id` (string, req), `memory_type` (string, req), `content` (string, req), `category` (string), `user_prompt` (string), `importance` (integer) | `forensics` |
| 139 | `save_pattern` | Save a code/behavior pattern for cross-session similarity search. | `session_id` (string, req), `pattern_type` (string, req), `pattern_signature` (string, req), `description` (string) | `forensics` |
| 140 | `update_memory_session_time` | Update the cumulative analysis time for a session. | `session_id` (string, req), `duration_seconds` (number, req) | `forensics` |

---

### 🛠️ Common Binary Utilities (`common_tools` — 34 tools)

*File Operations, Hashing, Patch Explanations & Assembly*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 141 | `add_priority_target` | Manually add an evidence-driven analysis target to the active case queue. | `case_id` (string, req), `target` (string, req), `kind` (string), `priority` (string), `reason` (string), `expected_next_step` (string), `evidence_refs` (array), `blockers` (array) | `static`, `malware`, `forensics`, `vuln-research` |
| 142 | `analyze_binary` | Perform a comprehensive, 1-turn binary analysis and orchestration summary. | `file_path` (string, req), `goal` (string), `decompile` (boolean), `timeout` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 143 | `assemble_instructions` | Assemble assembly instruction strings into raw machine byte values using Keystone. | `assembly_code` (string, req), `arch` (string), `mode` (string), `base_address` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 144 | `batch_execute` | Execute a batch of repeated or heterogeneous analysis operations within bounded resources. | `operations` (array, req), `max_concurrency` (integer), `item_timeout` (integer), `total_timeout` (integer), `stop_on_error` (boolean), `atomic` (boolean) | `static`, `malware`, `forensics`, `vuln-research` |
| 145 | `copy_to_workspace` | Copy any accessible file to the workspace directory. | `source_path` (string, req), `destination_name` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 146 | `create_case_state` | Create a persistent machine-readable analysis case bound to sample SHA-256 integrity. | `sample_path` (string, req), `case_name` (string), `initial_phase` (string), `session_id` (string), `hypotheses` (array), `targets` (array) | `static`, `malware`, `forensics`, `vuln-research` |
| 147 | `create_directory` | Create a new sub-directory within the workspace. | `directory_path` (string, req) | `static`, `malware`, `forensics`, `vuln-research` |
| 148 | `explain_patch` | Analyze differences between two binaries and explain changes in natural language. | `file_path_a` (string, req), `file_path_b` (string, req), `function_name` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 149 | `export_handoff_bundle` | Export a portable analyst handoff bundle for a sample. | `sample_path` (string, req), `case_id` (string), `session_id` (string), `artifact_paths` (array), `include_annotations` (boolean), `output_name` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 150 | `get_case_state` | Retrieve persistent analysis case state by ID or sample path. | `case_id` (string), `sample_path` (string), `full_details` (boolean) | `static`, `malware`, `forensics`, `vuln-research` |
| 151 | `import_handoff_bundle` | Verify and import an analyst handoff bundle. | `bundle_path` (string, req), `target_file_path` (string), `dry_run` (boolean) | `static`, `malware`, `forensics`, `vuln-research` |
| 152 | `inspect_analysis_view` | Paginate and filter a retained analysis result by its ``evidence_id``. | `evidence_id` (string, req), `facet` (string), `offset` (integer), `limit` (integer), `filter_query` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 153 | `investigate_vulnerability` | Analyze vulnerability exploitability, crash traces, and dangerous APIs in 1-turn. | `binary_path` (string, req), `target` (string), `crash_log` (string), `timeout` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 154 | `list_case_states` | List persistent analysis cases. | `phase` (string), `limit` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 155 | `list_workspace` | List all files in the workspace directory. | *(none)* | `static`, `malware`, `forensics`, `vuln-research` |
| 156 | `plan_next_analysis_targets` | Generate an evidence-ranked next-analysis plan for an active case. | `case_id` (string, req), `limit` (integer), `include_blocked` (boolean), `min_priority` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 157 | `populate_case_queue_from_triage` | Extract prioritized inspection leads from triage results and populate the case queue. | `case_id` (string, req), `triage_data` (object or string, req), `max_items` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 158 | `read_guidance_section` | Read the full markdown content of a specific guidance section by its locator. | `locator` (string, req), `max_chars` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 159 | `recommend_analysis_plan` | Recommend a goal-aware, depth-tiered analysis plan composed of existing MCP tools. | `target_file` (string), `objective` (string), `depth` (string), `sample_format` (string), `architecture` (string), `profile` (string), `time_budget_seconds` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 160 | `resolve_target_blocker` | Resolve a blocking dependency for a target; a blocked target becomes pending. | `case_id` (string, req), `target` (string, req), `resolution_note` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 161 | `resume_case_state` | Resume an existing analysis case with hash verification and actionable guidance. | `case_id` (string, req), `sample_path` (string), `verify_hash` (boolean) | `static`, `malware`, `forensics`, `vuln-research` |
| 162 | `retrieve_truncated_output` | Retrieve a continuation slice of a truncated output artifact from the workspace. | `artifact_path` (string, req), `offset` (integer), `length` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 163 | `run_file` | Identify file metadata using the ``file`` CLI utility. | `file_path` (string, req), `timeout` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 164 | `scan_workspace` | Batch identify the files in the workspace and parse the binaries among them. | `file_patterns` (array), `timeout` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 165 | `search_guidance` | Search reverse engineering playbooks, tool recipes, and documentation on demand. | `query` (string, req), `category` (string), `limit` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 166 | `transaction_begin` | Begin a new state mutation transaction. | `name` (string), `description` (string), `strict` (boolean), `auto_rollback_on_error` (boolean) | `static`, `malware`, `forensics`, `vuln-research` |
| 167 | `transaction_commit` | Commit the active transaction and persist changes into the undo history. | `transaction_id` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 168 | `transaction_redo` | Redo the last undone transaction(s). | `steps` (integer), `force` (boolean) | `static`, `malware`, `forensics`, `vuln-research` |
| 169 | `transaction_rollback` | Roll back the active transaction and restore pre-transaction Reversecore state. | `transaction_id` (string), `reason` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 170 | `transaction_status` | Inspect current transaction state, uncommitted mutations, and undo/redo history. | `transaction_id` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 171 | `transaction_undo` | Undo the last committed transaction(s). | `steps` (integer), `force` (boolean) | `static`, `malware`, `forensics`, `vuln-research` |
| 172 | `triage_incident` | Triage digital incident artifacts (PCAP, Memory dump, or Disk image) in 1-turn. | `artifact_path` (string, req), `artifact_type` (string), `focus` (string), `timeout` (integer) | `static`, `malware`, `forensics`, `vuln-research` |
| 173 | `update_case_state` | Incrementally update case state, phase, hypotheses, targets, blockers, or artifacts. | `case_id` (string, req), `phase` (string), `force_phase` (boolean), `add_step` (object), `add_hypothesis` (object), `update_hypothesis` (object), `add_target` (object), `update_target` (object), `add_blocker` (object), `resolve_blocker` (string), `add_artifact` (object) | `static`, `malware`, `forensics`, `vuln-research` |
| 174 | `update_priority_target` | Update a target's lifecycle status, unblock dependent targets on completion, and record findings. | `case_id` (string, req), `target` (string, req), `status` (string, req), `priority` (string), `findings` (array), `reason` (string) | `static`, `malware`, `forensics`, `vuln-research` |

---

### 🖥️ Server Lifecycle & State (`server_tools` — 2 tools)

*Server Status, Health & Memory Cache Management*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 175 | `get_server_health` | Get the current health status and resource usage of the MCP server. | *(none)* | `static`, `malware`, `forensics`, `vuln-research` |
| 176 | `get_tool_metrics` | Get detailed execution metrics for specific or all tools. | `tool_name` (string) | `static`, `malware`, `forensics`, `vuln-research` |

---

### 📋 Reporting & MITRE ATT&CK (`report_tools` — 14 tools)

*Session Reports, MITRE Mapping, SIGMA & VEX Generation*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 177 | `add_analysis_note` | Add a timestamped note to the analysis session. | `note` (string, req), `category` (string), `session_id` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 178 | `add_ioc` | Add an Indicator of Compromise to the current session. | `ioc_type` (string, req), `value` (string, req), `session_id` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 179 | `add_mitre_technique` | Add a MITRE ATT&CK technique to the session. | `technique_id` (string, req), `technique_name` (string, req), `tactic` (string, req), `session_id` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 180 | `create_analysis_report` | Generate a comprehensive analysis report. | `template_type` (string), `session_id` (string), `sample_path` (string), `analyst` (string), `classification` (string), `output_format` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 181 | `end_report_session` | End the current analysis session. | `session_id` (string), `status` (string), `summary` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 182 | `generate_sigma_rule` | Generate Sigma rules (YAML) for SIEM integration from extracted IOCs or API calls. | `title` (string, req), `iocs` (array), `api_calls` (array), `category` (string), `product` (string), `level` (string), `description` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 183 | `generate_vex_report` | Generate a CSAF 2.0 VEX JSON report from vulnerability findings. | `product_name` (string, req), `product_version` (string, req), `vulnerabilities` (string, req), `document_title` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 184 | `get_report_session_status` | Get current session information and collected data. | `session_id` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 185 | `get_system_time` | Get accurate system timestamp from the server. | *(none)* | `static`, `malware`, `forensics`, `vuln-research` |
| 186 | `get_timezone_info` | Get current timezone configuration and available options. | *(none)* | `static`, `malware`, `forensics`, `vuln-research` |
| 187 | `list_report_sessions` | List all analysis sessions with their status and duration. | *(none)* | `static`, `malware`, `forensics`, `vuln-research` |
| 188 | `set_severity` | Update the severity level of the analysis. | `severity` (string, req), `session_id` (string) | `static`, `malware`, `forensics`, `vuln-research` |
| 189 | `set_timezone` | Set the default timezone for timestamps. | `timezone` (string, req) | `static`, `malware`, `forensics`, `vuln-research` |
| 190 | `start_report_session` | Start a new malware analysis session. | `sample_path` (string), `analyst` (string), `severity` (string), `malware_family` (string), `tags` (string) | `static`, `malware`, `forensics`, `vuln-research` |

---

### ⚡ Dynamic Analysis & OS Sandbox (`dynamic_tools` — 5 tools)

*Execution Tracing, Crash Signals, Syscalls & Runtime Memory Dumps*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 191 | `capture_network_traffic` | Capture live network packets to a PCAP file and summarize communication flows. | `output_pcap` (string), `duration_seconds` (integer), `interface` (string), `bpf_filter` (string), `packet_limit` (integer) | `malware` |
| 192 | `dump_process_memory` | Execute a binary, wait for dynamic unpacking, and dump memory segments. | `file_path` (string, req), `arguments` (array), `wait_ms` (integer), `filter_permissions` (string), `output_name` (string), `timeout` (integer), `capture_pcap` (boolean) | `malware` |
| 193 | `generate_api_hook_library` | Generate and compile a user-space API hooking shared library for sandbox dynamic analysis. | `output_name` (string) | `malware` |
| 194 | `generate_seccomp_profile` | Generate an OCI/Docker Seccomp JSON profile or systemd filter for sandbox isolation. | `profile_type` (string), `custom_blocked_syscalls` (array), `output_filename` (string), `output_format` (string) | `malware` |
| 195 | `trace_execution` | Execute a binary under sandbox monitoring to trace runtime behavior. | `file_path` (string, req), `arguments` (array), `stdin_input` (string), `env_vars` (object), `timeout` (integer), `max_output_bytes` (integer), `capture_pcap` (boolean), `seccomp_profile` (string), `isolation_backend` (string), `api_hooking` (boolean), `resource_limits` (object) | `malware` |

---

### ⏳ Task Queue & Async Jobs (`core_task_queue` — 1 tools)

*Background Job Status & Result Retrieval*

| # | Tool Name | Description | Key Parameters | Profiles |
|:---:|---|---|---|---|
| 196 | `get_job_result` | Retrieve the status and result of a background job from the task queue. | `job_id` (string, req) | `static`, `malware`, `forensics`, `vuln-research` |

---

## 📁 Dynamic Context Resources (11 URIs)

Resources provide direct read-only context to AI clients without requiring tool invocations:

| URI Template | MIME Type | Description |
|---|:---:|---|
| `reversecore://guide` | `text/markdown` | Tool usage guide with file path rules and security practices |
| `reversecore://guide/structures` | `text/markdown` | Structure recovery and cross-reference analysis technical guide |
| `reversecore://tools` | `text/markdown` | Authoritative catalog and usage reference for all registered tools |
| `reversecore://logs` | `text/markdown` | Application and execution logs (tail 100 lines) |
| `reversecore://{filename}/metadata` | `text/markdown` | Binary file metadata, hashes, architecture, and headers |
| `reversecore://{filename}/func/{address}/xrefs` | `text/markdown` | Cross-references (to/from) for a specific function address |
| `reversecore://{filename}/func/{address}/context` | `text/markdown` | Contextual disassembly and call hierarchy for a function |
| `reversecore://{filename}/memory_map` | `text/markdown` | Virtual memory segment layout and permissions |
| `reversecore://{filename}/signatures` | `text/markdown` | Cryptographic and compiler signature detection results |
| `reversecore://{filename}/imports` | `text/markdown` | Imported dynamic libraries and symbol tables |
| `reversecore://{filename}/exports` | `text/markdown` | Exported function symbols and entry points |

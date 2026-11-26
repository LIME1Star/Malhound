# MALHOUND — Product Requirements Document

**Product name:** MALHOUND  
**Product category:** Malware reverse-engineering and behavioral-analysis desktop application  
**Tagline:** Hunt the behavior. Understand the binary.

## 1. Product Overview

MALHOUND is a Windows-focused desktop application for malware analysts and security researchers. It combines static executable analysis, disassembly, controlled dynamic instrumentation, evidence correlation, and investigation reporting in one local-first workstation.

The product is intended to help an analyst understand what a suspicious binary contains, what it does when executed in a controlled environment, and how the available evidence supports or contradicts behavioral hypotheses.

MALHOUND is an analysis tool, not an antivirus product. It must not present heuristic indicators as definitive proof of malicious behavior.

## 2. Problem Statement

Malware investigations often require analysts to move between separate tools for PE inspection, string extraction, disassembly, runtime monitoring, evidence collection, and report writing. This makes it difficult to maintain context and connect static indicators to observed runtime activity.

MALHOUND aims to bring these activities into one coherent workflow and make the relationship between findings explicit and traceable.

## 3. Product Goals

- Provide a usable GUI-first malware-analysis workstation.
- Perform reliable static analysis of Windows PE files.
- Provide useful disassembly and basic control-flow exploration.
- Support controlled dynamic analysis through instrumentation in an isolated Windows virtual machine.
- Correlate static findings with observed runtime events.
- Present behavioral hypotheses with supporting and contradicting evidence.
- Preserve investigation data and analyst annotations locally.
- Generate evidence-backed HTML and JSON reports.

## 4. Target Users

- Malware reverse engineers.
- Security researchers.
- Penetration testers expanding into malware analysis.
- Advanced cybersecurity students.
- Incident-response and threat-research practitioners.

The primary user is expected to understand basic executable formats, assembly concepts, and safe malware-analysis practices.

## 5. Supported Platform and File Types

### Initial platform

- Windows 10 and Windows 11, x64.
- Native desktop application.
- Initial analysis target: Windows Portable Executable (PE) files.

### Initial file support

- `.exe`
- `.dll`

### Architecture support

- x86
- x86-64

Unsupported formats and architectures must be identified clearly rather than partially or silently misinterpreted.

## 6. Investigation Management

Users must be able to:

- Create, rename, open, and delete investigations.
- Add multiple samples to an investigation.
- Store sample metadata and analysis results.
- Add notes, tags, and analyst annotations.
- Track analysis status and timestamps.
- Reopen an investigation without losing its collected evidence.

All investigation data is stored locally by default.

## 7. Sample Management

For every imported sample, MALHOUND must:

- Preserve the original file as an immutable sample artifact.
- Calculate SHA-256 as the primary file identifier.
- Optionally calculate MD5 and SHA-1 for compatibility with external references.
- Record file size, import time, and detected file type.
- Detect duplicate samples by cryptographic hash.
- Keep analysis outputs associated with the correct sample.
- Never execute a sample merely because it was imported.

## 8. Static Analysis

The static-analysis engine must inspect PE files and expose the results in a navigable GUI.

### 8.1 PE structure inspection

Display, where present and valid:

- DOS header.
- NT headers and PE signature.
- COFF file header.
- Optional header.
- Data directories.
- Section table.
- Entry point.
- Image base.
- Architecture and subsystem.
- File and section alignment.
- Section permissions and characteristics.

Malformed, truncated, overlapping, or suspicious structures should be reported with offsets and clear explanations. The parser must handle malformed input safely.

### 8.2 Imports and exports

- List imported DLLs and functions.
- Display exported symbols.
- Identify delay-loaded imports where available.
- Show ordinals and relevant metadata.
- Allow filtering and searching.

An imported function is an indicator only. Its presence must not be described as proof that the function is called or that a particular behavior occurs.

### 8.3 String extraction

Extract and display:

- ASCII strings.
- UTF-16LE strings.
- File offsets.
- String lengths.
- Basic classification where feasible, such as URLs, IP addresses, paths, registry paths, and suspicious command fragments.

String classification must remain transparent and must not imply that a string was used at runtime.

### 8.4 Entropy analysis

- Calculate entropy for the overall file and individual sections.
- Display section-level results.
- Highlight unusually high-entropy regions as potential indicators of packing, encryption, or compressed data.
- Explain that high entropy is not proof of packing or maliciousness.

### 8.5 Hashes and structural indicators

- Calculate SHA-256, MD5, and SHA-1.
- Identify unusual section names, permissions, sizes, and layouts.
- Identify suspicious or inconsistent PE metadata.
- Present the reason for every generated indicator.

## 9. Disassembly and Code Exploration

MALHOUND must provide a disassembly workspace backed by Capstone.

### Required capabilities

- Disassemble supported x86 and x86-64 code regions.
- Display virtual address, file offset where applicable, bytes, mnemonic, operands, and instruction size.
- Navigate from the entry point and selected code locations.
- Identify candidate functions using documented heuristics.
- Display references and cross-references where available.
- Provide basic basic-block and control-flow graph exploration.
- Allow analysts to add comments, labels, and bookmarks.

Function boundaries inferred heuristically must be marked as candidates, not guaranteed function boundaries. The interface must communicate uncertainty where analysis is incomplete.

## 10. Dynamic Analysis

Dynamic analysis must be performed only inside a dedicated, isolated Windows virtual machine.

### 10.1 Execution safety requirements

- Never execute an untrusted sample directly on the analyst's host.
- Require a configured and verified analysis VM.
- Verify the expected isolation configuration before allowing execution.
- Do not provide unrestricted access from the guest to the host filesystem.
- Disable shared folders and shared clipboard for the analysis environment.
- Use controlled networking, with network access disabled by default unless the analyst explicitly configures a contained test network.
- Support VM snapshots and restoration to a known clean state.
- Provide a clear stop/kill control for an active analysis.
- Show the analyst which VM and isolation configuration will be used before execution.

If the isolation state cannot be verified, MALHOUND must refuse to launch the sample.

### 10.2 Runtime instrumentation

Use Frida to collect supported runtime events from the isolated analysis environment.

Potential event categories include:

- Process creation and termination.
- Module loading.
- Memory allocation and memory-protection changes.
- File activity.
- Registry activity.
- Network metadata and connection attempts.
- Thread creation.
- Selected API calls and arguments where safely and reliably observable.

Instrumentation coverage depends on architecture, privileges, target behavior, anti-instrumentation techniques, and the execution path. MALHOUND must show collection limitations and errors rather than implying complete visibility.

### 10.3 Runtime timeline

Display events chronologically with:

- Timestamp.
- Process and thread context where available.
- Event category.
- API or operation name.
- Relevant arguments and return values where collected.
- Source and collection status.
- Links to related evidence.

Allow filtering by process, event category, time range, and keyword.

## 11. Behavioral Correlation and Reconstruction

This is a central product capability.

MALHOUND should correlate:

- Static imports and exports.
- Extracted strings.
- PE metadata and section characteristics.
- Disassembly observations.
- Runtime events.
- Process and module relationships.
- File, registry, memory, and network activity.

### 11.1 Behavioral hypotheses

The system may propose hypotheses such as:

- Possible process injection.
- Possible persistence behavior.
- Possible memory manipulation.
- Possible information collection.
- Possible network communication.
- Possible file modification.
- Possible execution or process discovery.

Every hypothesis must include:

- A plain-language explanation.
- Supporting evidence references.
- Contradicting or missing evidence where relevant.
- The analysis source: static, dynamic, or correlated.
- A confidence description with an explanation of its basis.
- An explicit distinction between observed facts and inferred behavior.

The system must not claim that an API import alone proves behavior. A hypothesis must not be presented as a confirmed conclusion unless the analyst explicitly confirms it based on the evidence.

## 12. Evidence Management

Evidence is a first-class part of an investigation.

Users must be able to:

- Open an evidence item and inspect its source.
- Navigate from a behavioral hypothesis to its supporting events or static findings.
- Add analyst notes.
- Mark findings as confirmed, rejected, or requiring further investigation.
- Export evidence references with reports.
- Preserve timestamps and source metadata.

Evidence records should be traceable to the sample and analysis run that produced them.

## 13. Desktop GUI

MALHOUND is GUI-first. The interface should feel like a focused reverse-engineering workstation, not a generic administration dashboard.

### Main workspaces

1. **Investigation Home** — investigation overview, samples, status, and recent activity.
2. **Binary Explorer** — PE headers, sections, imports, exports, hashes, strings, and entropy.
3. **Disassembly** — instruction-level navigation and code inspection.
4. **Control Flow** — basic blocks and control-flow graph exploration.
5. **Runtime Analysis** — VM status, execution controls, instrumentation status, and event timeline.
6. **Behavioral Analysis** — hypotheses and correlated evidence.
7. **Evidence Explorer** — searchable evidence repository and annotations.
8. **Report Viewer** — report preview and export.

### Interaction requirements

- Long-running analysis tasks must not freeze the interface.
- Show progress, status, and useful error details.
- Support cancellation where safe.
- Provide searchable and filterable tables and event lists.
- Preserve navigation context when moving between related evidence.
- Make uncertainty and collection limitations visible.
- Provide useful empty, loading, and error states.

## 14. Reporting and Export

Generate:

### HTML report

Include:

- Investigation metadata.
- Sample identity and hashes.
- Analysis environment details.
- Static-analysis findings.
- Disassembly observations where selected.
- Runtime event summaries.
- Behavioral hypotheses.
- Evidence references.
- Analyst annotations.
- Limitations and collection gaps.

### JSON export

Provide structured, machine-readable data for:

- Investigation metadata.
- Samples.
- Static findings.
- Runtime events.
- Behavioral hypotheses.
- Evidence references.
- Analyst annotations.

Reports must distinguish tool-generated observations from analyst-authored conclusions. Do not silently omit failed or unavailable analysis stages.

## 15. Technical Requirements

### Desktop application

- Tauri desktop shell.
- React and TypeScript GUI.
- Windows x64 as the initial target.

### Analysis core

- C17 for PE parsing, binary structures, low-level inspection, and core binary-analysis operations.
- Python for orchestration, analysis-job management, Frida integration, evidence normalization, correlation, and report generation.
- Capstone for disassembly.
- Frida for runtime instrumentation.
- SQLite for local investigation storage.

### Component responsibilities

**C17 core**
- Owns low-level PE parsing and binary inspection.
- Exposes a defined interface to the orchestration layer.
- Must use defensive parsing and explicit bounds checks.

**Python orchestration**
- Coordinates analysis jobs.
- Integrates runtime instrumentation.
- Normalizes events and findings.
- Performs evidence correlation.
- Generates reports.

**React/TypeScript GUI**
- Presents investigation data and analysis workspaces.
- Starts, monitors, and cancels supported jobs.
- Does not implement binary-analysis logic in the frontend.

**Tauri integration**
- Provides desktop packaging and controlled communication between the GUI and local analysis services.
- Must expose only the operations required by the application.

### Persistence

- SQLite for investigation metadata and indexed findings.
- Filesystem-backed storage for original samples and larger analysis artifacts.
- Clear separation between original samples and generated artifacts.

## 16. Security and Reliability Requirements

- Treat every imported binary as untrusted input.
- Defend the C core against out-of-bounds reads, integer overflow, invalid offsets, and malformed structures.
- Avoid unsafe shell construction and uncontrolled command execution.
- Validate all paths and user-supplied values.
- Keep dynamic execution inside the verified analysis VM.
- Do not automatically upload samples or investigation data to external services.
- Record analysis failures and partial results.
- Avoid presenting missing telemetry as evidence that behavior did not occur.
- Keep logs useful for troubleshooting without exposing unnecessary sensitive data.

## 17. Non-Functional Requirements

### Reliability
Repeated analysis of the same sample under the same recorded conditions should produce reproducible results where the underlying environment permits it.

### Performance
Large files and long-running analysis tasks must be handled without freezing the GUI. Resource-intensive operations should run as background jobs.

### Maintainability
The C core, Python orchestration layer, and GUI must have explicit interfaces and separable responsibilities.

### Usability
An analyst should be able to move from a sample overview to a finding, then to its supporting evidence, without losing investigation context.

### Transparency
Every finding should identify its source and limitations. Inferences must be distinguishable from observations.

## 18. Out of Scope

MALHOUND is not intended to be:

- A general-purpose antivirus.
- An endpoint detection and response platform.
- A cloud malware-scanning service.
- A full replacement for a professional debugger.
- A universal decompiler.
- A guaranteed universal malware unpacker.
- An automatic malware-removal product.
- A system that guarantees detection or classification of all malware.

## 19. Acceptance Criteria

The product is acceptable when an analyst can:

1. Create an investigation and import a Windows PE sample without executing it.
2. View accurate sample hashes and basic file metadata.
3. Inspect PE headers, sections, imports, exports, strings, and entropy.
4. Navigate supported code regions in the disassembly workspace.
5. Configure and verify an isolated Windows analysis VM.
6. Run a sample only when the required isolation checks pass.
7. Collect supported runtime events and inspect them in a timeline.
8. Navigate from a behavioral hypothesis to the evidence supporting it.
9. Add analyst annotations and investigation conclusions.
10. Export an HTML report and structured JSON data.
11. Reopen the investigation and retain its associated findings and evidence.

## 20. Product Principles

- Evidence over assumptions.
- Explainable analysis over opaque scores.
- Safe execution over convenience.
- Useful depth over feature count.
- Analyst control over automatic conclusions.
- Local-first handling of sensitive samples.
- Clear limitations over false confidence.

## 21. Product Definition

MALHOUND is a GUI-first malware reverse-engineering workstation that combines C-based binary analysis, Python-powered orchestration and correlation, and isolated runtime instrumentation to help analysts investigate Windows malware through traceable evidence.

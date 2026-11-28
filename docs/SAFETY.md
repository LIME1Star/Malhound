# MALHOUND safety contract

MALHOUND is a static-first analysis workbench. Read this before
analyzing anything.

## What MALHOUND never does

- **Never executes a sample on the host.** Static analysis parses
  bytes: PE structure, strings, disassembly, pseudo-C lifting, rule
  matching. No code path loads or runs a sample on the host CPU. One
  exception to "no emulation": the analyst-triggered decode-stub
  emulation runs sample instructions inside the Unicorn CPU emulator
  (instruction and time caps, no host syscalls, no host memory access,
  stops at API calls and unknown memory). Real execution happens only
  in a VM you provide.
- **Never treats an indicator as proof.** A string that looks like a
  URL, an IP, or a filename is reported as what it is - a string that
  matches a pattern. Whether the sample uses it at runtime is a
  separate question that only dynamic evidence or analyst judgment
  can answer.
- **Never hides a failed stage.** If disassembly fails, unpacking
  finds nothing, or a run never happened, the UI and the report say
  so explicitly. Missing evidence is shown as missing.
- **Never confirms a hypothesis on its own.** Behavioral hypotheses
  stay `proposed` until the analyst confirms or rejects them.

## What the analyst must guarantee

Dynamic analysis runs the sample **for real** inside a virtual
machine. MALHOUND verifies what it can (clean snapshot, no shared
clipboard/drag-and-drop, contained networking where configured) and
records exactly what it verified in each run's isolation report. It
cannot verify what it cannot see:

- The VM's network isolation is your responsibility. A misconfigured
  host-only or bridged network can let a sample reach your LAN or
  the internet.
- The VM software itself must be trustworthy and up to date. Guest
  escapes are outside MALHOUND's control.
- Samples on the host are inert files, but handle them as hostile:
  don't open them, don't let indexing tools execute preview handlers
  on them, keep them in directories your AV/EDR policy allows.

Every dynamic run records its own isolation checks and collection
gaps. Read them before trusting the run's events.

## How to read indicators vs. evidence

| You see | It means | It does not mean |
| --- | --- | --- |
| IOC in static strings | a matching string exists in the file | the sample contacts/uses it |
| YARA rule match | byte patterns similar to the rule's family | the sample is that family |
| Capability hit | the code contains the pattern | the capability is exercised |
| Runtime event | the guest OS/API observed it in the VM | the same happens outside a VM |
| Hypothesis (proposed) | the tool's inference from the above | a conclusion |

Confidence labels carry their basis (`confidence_basis`): what the
claim rests on and how much of it was verified.

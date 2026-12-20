# Real-VM dynamic validation record (DYN-003 / gate G5)

This is the record template AND the step-by-step protocol for running
dynamic analysis against a real Windows guest (audit §8.6). Fill every
`...` field during the run; an empty field means the gate is not met.
The protocol runs on the analysis host (Windows + VirtualBox). Nothing
here executes a malware sample: the only program run in the guest is
the benign fixture, whose behavior is fully known.

## 0. Environment record

| Field | Value |
|---|---|
| Date | ... |
| MALHOUND commit | ... |
| Host OS build (`winver`) | ... |
| VirtualBox version (`VBoxManage --version`) | ... |
| Guest OS build | ... |
| Frida server version (guest) | ... |
| VM name / clean snapshot | ... |

## 1. Build the benign fixture

From a "x64 Native Tools Command Prompt for VS":

    cd scripts\dynamic-fixture
    cl /W4 /EHsc mh_benign_fixture.c /Fe:malhound-benign-fixture.exe

The fixture writes its own ground-truth log to
`C:\malhound-fixture\ground-truth.log` inside the guest, in order:
file create+write, child process spawn/exit, registry set, DNS +
loopback connect attempt, LoadLibrary.

## 2. Preflight (step 3 of §8.6)

    python scripts\validate_vm_lifecycle.py --vm <vm-name>

Must print PREFLIGHT PASSED (gate + restore + start + post-start
re-check + poweroff, no sample involved). Paste the output below.

    ...

## 3. Fixture runs through serve (step 4)

Three times, against the running app path:

    set MALHOUND_DATA=%TEMP%\mh-validate-run<N>
    malhound-orchestrator serve
      -> create_investigation {"name": "vm-validation"}
      -> import_sample {"investigation_id": 1, "path": "<built fixture.exe>"}
      -> request_dynamic_run {"sample_id": 1, "vm_name": "<vm-name>",
                              "guest_user": "...", "guest_password": "..."}
      -> (in the guest: the agent executes the fixture; or start it
          manually once the collector reports ready)
      -> stop_dynamic_run {"run_id": <id>}
      -> timeline {"run_id": <id>}

Record per run: run id, isolation report, event count, limitations.

| Run | run_id | events | limitations recorded |
|---|---|---|---|
| 1 | ... | ... | ... |
| 2 | ... | ... | ... |
| 3 | ... | ... | ... |

## 4. Observed vs ground truth (step 5)

Compare `timeline` against the fixture's ground-truth log. Per
category: observed / missed / extra. Missed events are known
limitations - record them, never hide them.

| Category | Expected (from fixture) | Observed | Missed | Extra |
|---|---|---|---|---|
| process | child spawn + exit | ... | ... | ... |
| file | 2 creates + write | ... | ... | ... |
| registry | 1 set | ... | ... | ... |
| network | 1 dns + 1 connect attempt | ... | ... | ... |
| module | 1 load | ... | ... | ... |
| memory/injection | none (fixture does none) | ... | ... | ... |
| thread | none expected; category currently unhooked | n/a | n/a | n/a |

## 5. Negative tests (step 6) - each must refuse or record a limitation

| Case | How | Expected | Result |
|---|---|---|---|
| NAT adapter attached | reconfigure VM, rerun preflight | gate FAIL, run refused | ... |
| Shared folder added | add one, rerun preflight | gate FAIL, run refused | ... |
| Clean snapshot missing | rename snapshot | gate FAIL, run refused | ... |
| Guest unreachable | power off, request run | run failed with recorded step | ... |
| Hook install failure | wrong frida_address | partial/error events, not silent | ... |

## 6. Cleanup test (step 7)

Kill the sidecar (`malhound-orchestrator serve`) mid-run, then check
`VBoxManage showvminfo <vm>` state and the recorded run status:

    ...

Expected: VM left running is reported on next start (run is not shown
as cleanly stopped); the run row and events collected so far persist.

## 7. Sign-off

| Field | Value |
|---|---|
| Executed by | ... |
| Logs attached (paths) | ... |
| Verdict (pass / pass-with-limitations / fail) | ... |

---

# Installer clean-machine checklist (RB-21 / BLD-005 / gate G13)

Run on a clean Windows 10 AND Windows 11 machine (or VM) without the
repo, without Python, without Node:

| # | Check | Win10 | Win11 |
|---|---|---|---|
| 1 | Install from the NSIS installer; no SmartScreen bypass beyond the documented unsigned-build warning | ... | ... |
| 2 | App launches to Investigation Home without console errors | ... | ... |
| 3 | THIRD-PARTY-NOTICES.txt present in the install dir | ... | ... |
| 4 | Create investigation, import a known-benign PE (e.g. the vendored PuTTY fixture), run static analysis: findings land, job completes | ... | ... |
| 5 | Rules stage reports rules_loaded > 0 (MH-008 regression check on the installed app) | ... | ... |
| 6 | Export HTML+JSON report; open both | ... | ... |
| 7 | Close the app mid-analysis; reopen: interrupted job shown as interrupted, no stuck "running" | ... | ... |
| 8 | Uninstall: app dir removed, MALHOUND_DATA left intact (user data is not deleted) | ... | ... |
| 9 | Installer filename matches version (MALHOUND_<v>_x64-setup.exe) | ... | ... |

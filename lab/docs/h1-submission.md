# HackerOne submission draft — PlayStation program

Status: ready to review and submit. Written in English for direct paste into
the HackerOne report form. Before submitting, confirm on the live program page
(hackerone.com/playstation/policy_scopes, last seen 2026-11-21) that console
assets are still listed; if they are not, use Sony's public VDP (secure.sony.com)
instead.

Suggested fields
- Title: PS5 14.23: unprivileged title can panic the kernel through
  unvalidated syscall arguments
- Asset: PS5 console / system software (14.23)
- Weakness: CWE-476 (NULL pointer dereference) / CWE-617 (reachable assertion)
  — availability only, no memory corruption claimed
- Severity: Low (availability)
- Attachments: optional KDB / panic screen photo, loader state capture

---

## Title

PS5 system software 14.23: a sandboxed title process can take down the
console kernel with unvalidated system call arguments

## Summary

On a retail PS5 running the current system software (14.23 /
26.07-14.23.00), a normal, unprivileged title process (uid 1,
`is_in_sandbox = 1`, `is_development_mode = 0`) can terminate itself and, in
several cases, leave the whole console unresponsive, by issuing specific
system calls.

The calls we tested are ordinary FreeBSD/Sony system calls that a title is
allowed to issue (the syscall instruction itself is executed from the
legitimate libkernel wrapper). Their arguments are attacker-chosen. On 14.23 a
large number of them take a kernel path that faults instead of returning the
error the sandbox policy or upstream FreeBSD semantics require.

No kernel exploit, no devkit and no modified console are needed for the
behaviour itself: the code that triggers it is plain code of the title
process. We reached a position to run such code through a public userland
entry point (Luac0re, a public PS2-emulator escape), but the syscalls below
are equally issuable by any PS4-compatible title's own code — a malicious or
buggy game build could do the same.

Impact: local denial of service (console becomes unresponsive and needs a
power cycle). We have not demonstrated memory corruption, information
disclosure or privilege escalation, and we do not claim any.

## Affected platform

- PlayStation 5, system software 14.23 (26.07-14.23.00)
- Context: `ps2emu` process of a PS2-classic title (Star Wars Racer Revenge,
  CUSA03492), uid 1, sandboxed, no devkit
- Presumably other 14.xx builds; older firmware not tested

## Reproducibility

- Every listed trigger reproduced at 100% over multiple sessions.
- Control baseline: 15 consecutive no-op calls in the same session did not
  disturb the process, so the failures are not loader flakiness.
- Failure modes observed:
  - the title process dies; the loader socket stops answering and the game
    closes (console otherwise usable), or
  - the console stops responding entirely (no network, no display activity)
    and has to be power cycled.
  We did not systematically map every trigger to one of the two modes; both
  were observed across the set.

## Steps to reproduce (one trigger)

1. Have any PS4-compatible title process run code of your choice (for testing
   we used the public Luac0re userland entry point; the calls below do not
   depend on it).
2. Issue the system call through the normal libkernel wrapper, i.e. in the
   title's own code:
   ```c
   /* rax = syscall number, then call the libkernel stub for that number */
   syscall_stub(0x205 /* cap_getmode */, 0, 0, 0, 0, 0, 0);
   ```
   (The same call can be made through the documented libkernel wrapper when
   one exists; we used the raw wrapper slot so that argument values are fully
   under our control.)
3. Observe: the title process terminates; in several cases the console
   requires a restart.

## Representative triggers (expected vs. observed)

| # | syscall | expected behaviour | observed |
|---|---|---|---|
| 0x1A | `ptrace` | EPERM from the sandbox | process/console kill |
| 0x205 | `cap_getmode` | EPERM (Capsicum is not permitted) | process kill |
| 0x23D | `mdbg_call` | EINVAL/EPERM (debug call) | process kill |
| 0x2C1 | `get_phys_page_size` | return the page size | process kill |
| 0x2CD | `dl_get_info_2` | EINVAL, or fill the output buffer | process kill (only when a valid output buffer is passed; the zero-argument call looked harmless) |

Two further behaviours are the same class:

- any syscall number above the firmware's table (0x2D2 is the last valid one)
  kills the process immediately instead of returning ENOSYS;
- `mdbg_service` (0x259) operation 3 kills the process when called with no
  arguments, while operations 0-2 return success/EINVAL/ENOSYS.

## Scope of the trigger set

We confirmed 50 distinct syscall numbers as triggers during a complete
classification of the 723 slots of the 14.23 table. They cluster into
recognisable classes:

- NULL-path syscalls (`creat`, `link`, `mkfifo`, `lchown`, …) — fault instead of EFAULT
- policy gaps (`ptrace`, `ktrace`, `utrace`, `setgid`, `setresuid`,
  `kldunload`, `nmount`, Capsicum) — crash instead of EPERM
- SysV IPC / POSIX mqueue / AIO singles
- Sony custom getters (`0x2C1`, `0x2C9`, `0x2CD`)
- anomaly slots whose behaviour does not match the public table names

We are deliberately including only five representatives in this report. The
full list with exact argument shapes can be provided after triage confirms
that console findings are in scope for this program (we would rather not
publish a ready-made denial-of-service list).

## Root-cause hypotheses (not proven)

- NULL-path class: Sony's wrappers dereference user pointers without the
  checks the corresponding FreeBSD code performs.
- Policy gaps: calls that the sandbox should reject are not hooked; their
  unhardened implementations fault in kernel context instead of returning
  EPERM. For contrast, `setuid`, `seteuid` and `setegid` are properly hooked
  and return EPERM.
- Sony custom getters: several of them treat a missing or unchecked argument
  as a pointer.

## Suggested remediation

Return the documented error codes (EFAULT / EINVAL / EPERM / ENOSYS) for the
argument combinations above instead of entering faulting kernel paths; audit
the Sony custom range 0x214-0x2D2 for the same pattern (missing pointer
validation, unimplemented-op dispatch that aborts).

## What this report does not claim

- No memory corruption, no controlled write, no information leak.
- No privilege escalation and no sandbox escape: the process stays uid 1,
  sandboxed.
- The trigger itself does not depend on a jailbreak; only our ability to test
  it did. The public Luac0re entry point is used as a test vehicle only and is
  not part of the finding (it is public and older than 7 days).

## Disclosure

Happy to keep this private and to provide the full trigger list, per-trigger
failure mode and any additional logging (panic screen captures) on request.
We will not publish the trigger set until the issue is resolved or the
program asks otherwise.

## Environment details

- Console: PS5 (retail), system software 14.23 / 26.07-14.23.00
- Title used as test vehicle: Star Wars Racer Revenge, CUSA03492 (any
  PS4-compatible title should behave the same way)
- Process context: `ps2emu`, uid 1, `is_in_sandbox = 1`,
  `is_development_mode = 0`
- Syscall entry: libkernel syscall stub (`mov rax, <num>; mov r10, rcx;
  syscall; ret`), arguments chosen by the caller

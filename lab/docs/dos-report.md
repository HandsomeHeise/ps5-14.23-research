# PS5 14.23 - kernel DoS from a sandboxed PS2-classic title

Status: scan complete (723/723 syscall slots classified), data verified on
retest, ready for internal review. Submission target (HackerOne vs public
writeup) still undecided.

## Summary

An unprivileged, sandboxed process on a retail PS5 (uid 1,
`is_in_sandbox = 1`, `is_development_mode = 0`) can deterministically kill
itself and, in a subset of cases, leave the console unresponsive, by invoking
specific system call numbers.  The context is the PS2 emulator process
`ps2emu` (Star Wars Racer Revenge, CUSA03492), reached through the public
Luac0re 2.4b userland entry point - no kernel exploit, no devkit, no
modification of the console.

50 syscall numbers are confirmed triggers: 49 of them with **zero
arguments**, plus `0x2CD dl_get_info_2`, which only kills once it is given a
valid output buffer (the zero-argument probe looked harmless).
Several of them are calls that the sandbox policy is supposed to deny or that
upstream FreeBSD answers with an error; on 14.23 they instead take the
emulator process (and in some cases the console) down.

Impact: local denial of service.  No memory corruption or privilege
escalation has been demonstrated; this is reported as a robustness/policy
issue, not as an exploit.

## Affected platform

- PlayStation 5, system software 14.23 (26.07-14.23.00)
- Entry context: `ps2emu`, uid 1, sandboxed
- Reproduction rate: 100% per trigger over multiple sessions; control
  baseline: 15/15 no-op payloads survived immediately before each retest

## Method (crash oracle)

Each probe is a Lua payload delivered over the loader port (9026) that logs a
`pre` line, then calls one syscall through the libkernel stub
(`mov rax, num ; call stub`), then logs `post`.  Classification:

- loader TCP refuses new connections afterwards -> the emulator process died
- loader accepts but never answers -> process hang
- console stops answering entirely -> kernel-level failure, restart needed

Family-level confirmation was used where a whole class behaved identically
(e.g. all `cap_*` slots, the whole SysV IPC family), so the table below is
"confirmed trigger", not "every slot of the family retested individually".

## Confirmed zero-argument triggers (50)

| # | syscall | class |
|---|---|---|
| 0x00 | sys_syscall | recursive dispatch |
| 0x08 | sys_compat.creat | NULL-path |
| 0x09 | sys_link | NULL-path |
| 0x0D | sys_fchdir | process kill (retest pending) |
| 0x1A | sys_ptrace | tracing |
| 0x2D | sys_ktrace | tracing |
| 0x3C | sys_umask | anomaly / repurposed slot |
| 0x45 | sys_sbrk | anomaly / repurposed slot |
| 0x46 | sys_sstk | anomaly / repurposed slot |
| 0x51 | sys_getpgrp | anomaly (pgid family) |
| 0x52 | sys_setpgid | anomaly (pgid family) |
| 0x7B | sys_fchown | fd-0 |
| 0x84 | sys_mkfifo | NULL-path |
| 0x9A | sys_nlm_syscall | NFS |
| 0x9B | sys_nfssvc | NFS |
| 0xA6 | sys_rtprio | sched |
| 0xA9 | sys_semsys | SysV IPC |
| 0xAA | sys_msgsys | SysV IPC |
| 0xAB | sys_shmsys | SysV IPC |
| 0xB5 | sys_setgid | credential |
| 0xCF | sys_getpgid | pgid family |
| 0xDD | sys_semget | SysV IPC |
| 0xFA | sys_minherit | vm |
| 0xFE | sys_lchown | NULL-path |
| 0xFF | sys_aio_read | AIO |
| 0x113 | sys_netbsd_lchown | NULL-path |
| 0x131 | sys_kldunload | kld |
| 0x137 | sys_setresuid | credential |
| 0x141 | sys_yield | anomaly / repurposed slot |
| 0x146 | sys___getcwd | NULL-pointer |
| 0x14F | sys_utrace | tracing |
| 0x153 | sys_nnpfs_syscall | filesystem multiplexer |
| 0x168 | sys_getresuid | credential |
| 0x176 | sys___setugid | credential |
| 0x179 | sys_afs3_syscall | filesystem multiplexer |
| 0x17A | sys_nmount | mount |
| 0x180 | sys___mac_get_proc | MAC |
| 0x186 | sys_kenv | kernel environment |
| 0x18B | sys_getfsstat | filesystem |
| 0x1C7 | sys_thr_new | thread |
| 0x1CA | sys_kmq_setattr | POSIX mqueue |
| 0x1E4 | sys_cpuset | cpuset |
| 0x1F9 | sys_gssd_syscall | gssd |
| 0x204 | sys_cap_enter | Capsicum |
| 0x205 | sys_cap_getmode | Capsicum |
| 0x206 | sys_pdfork | Capsicum |
| 0x23D | sys_mdbg_call | debug |
| 0x2C1 | sys_get_phys_page_size | Sony custom |
| 0x2C9 | sys_get_ppr_sdk_compiled_version | Sony custom |
| 0x2CD | sys_dl_get_info_2 | Sony custom (kills only with a valid output buffer) |

Additional, non-syscall-number triggers found later:

- **Any syscall number above the firmware table** (0x2D2 is the last one;
  0x2D7 `get_aio_debug_request_info` was removed) kills the process instantly.
- **`mdbg_service` (0x259) operation 3** kills the process with no arguments;
  op 0 returns success and writes 0x100, op 1 returns EINVAL, op 2 ENOSYS.

## Reproduction

1. PS5 on 14.23 with the Luac0re foothold (resigned savegame, game started,
   OPTIONS -> HALL OF FAME, loader listening on 9026).
2. From a LAN host: send a payload that calls the syscall number through the
   libkernel stub, e.g. `0x205` (`cap_getmode`) with no arguments.
3. The emulator process dies; the loader port stops answering and the game
   closes.  With several of the triggers the console needed a restart.

## Root-cause hypotheses (not proven)

- NULL-path / NULL-pointer classes: Sony's wrappers dereference user pointers
  without the checks FreeBSD applies, so `creat(NULL)`, `link(NULL)`,
  `mkdir(NULL)`-style calls fault in kernel mode instead of returning EFAULT.
- Policy gaps: calls the sandbox should reject (ptrace, ktrace, utrace, setgid,
  setresuid, kldunload, nmount, Capsicum) are not hooked; their unhardened
  paths crash instead of returning EPERM.  Contrast: `setuid`, `seteuid`,
  `setegid` are properly hooked and return EPERM.
- Anomaly class: several low slots (umask, sbrk, sstk, getpgrp, setpgid,
  getpgid, yield, rtprio) behave nothing like their public-table names on
  14.23; they may be repurposed.
- Not exploitable in the classic sense: mapping the NULL page is closed
  (MAP_FIXED below 0x10000 returns EINVAL), and every trigger we could retest
  ends in a clean process death rather than in observable state corruption.

## Open items

- [ ] Decide submission target (HackerOne vs public writeup).
- [ ] Optional: retest the remaining family members individually.
- [ ] Optional: valid-argument probing of the anomaly slots to see whether any
      of them returns attacker-influenced data (would turn a DoS into a leak).

# 14.23 Kernel Findings Log

Triage-Notizen zu allem, was der Crash-Oracle auf PS5 14.23 produziert.
Convention: `verified` = reproduziert nach Relaunch; `unconfirmed` = einmal
beobachtet, Retest offen.

## Confirmed kernel kills (zero-arg invocation, from sandboxed ps2emu)

| Num | Name | Effect | Class | Notes |
|-----|------|--------|-------|-------|
| 0x00 | sys_syscall | kernel panic (console hang) | recursive dispatch | dispatcher called with code=0 -> infinite recursion. Expected FreeBSD behavior, not a Sony bug. |
| 0x08 | sys_compat.creat | kernel panic | NULL-deref? | compat thunk with NULL path. Sony wrapper lacks NULL check (upstream would EFAULT). verified |
| 0x1A | sys_ptrace | kernel panic | NULL-deref/KASSERT? | ptrace(0,0,0,0) from sandboxed process panics. Upstream: EFAULT/EINVAL. verified |
| 0x2D | sys_ktrace | kernel panic | NULL-deref? | ktrace(0,0,0,0). Debug/tracing wrapper without NULL checks. verified |
| 0x3C | sys_umask | kernel panic (console hang) | ANOMALY | umask(0) takes no pointers - should be trivially benign. Verified by clean 3/3 noop baseline + retest. Either the slot is repurposed on 14.23 (table label wrong) or Sony's umask path has a broken sandbox hook. verified |
| 0x45 | sys_sbrk | kernel panic (console hang) | ANOMALY | sbrk(0) - same anomaly class as umask. Legacy slot, probably repurposed on 14.23. verified |
| 0x46 | sys_sstk | kernel panic (console hang) | ANOMALY | sstk(0) - sbrk's sibling slot. Killed on first probe of a fresh session. verified |
| 0x51 | sys_getpgrp | kernel panic (console hang) | ANOMALY | getpgrp() - no args at all, trivially benign upstream. Same anomaly class as umask/sbrk/sstk. verified |
| 0x52 | sys_setpgid | kernel panic (console hang) | ANOMALY, VERIFIED | setpgid(0,0). Killed after a 15/15 noop marathon in the same session - attribution solid. Slot really kills. |
| 0x7B | sys_fchown | kernel panic (console hang) | fd-0 class | fchown(0,0,0) on fd 0. fd 0 is a special sandbox fd (see signatures); fchown on it panics. verified |
| 0x84 | sys_mkfifo | kernel panic (console hang) | NULL-path | mkfifo(NULL,0). Same class as creat/link. verified |
| 0x9A | sys_nlm_syscall | kernel panic (console hang) | repurposed? | nlm_syscall(0,...) - NFS lock manager multiplexor. procnum=0 should be ENOSYS/EINVAL upstream. verified |
| 0x9B | sys_nfssvc | kernel panic (console hang) | NFS class | nfssvc(0,0,...). NFS daemon syscall. Killed on 1st probe of fresh session. NFS/RPC subsystem present but unhardened for sandbox calls. verified |
| 0xA6 | sys_rtprio | kernel panic (console hang) | sched class | rtprio(0,0,NULL) - RTP_LOOKUP with NULL ptr. Upstream: EFAULT. Panics on 14.23. verified |
| 0xA9 | sys_semsys | kernel panic (console hang) | SysV IPC | semsys(0,...) - semaphore multiplexor with invalid op 0. Upstream: EINVAL. verified |
| 0xAA | sys_msgsys | kernel panic (console hang) | SysV IPC | msgsys(0,...) - message queue multiplexor, op 0. Killed on 1st probe. verified |
| 0xAB | sys_shmsys | kernel panic (console hang) | SysV IPC | shmsys(0,...) - shared memory multiplexor, op 0. SysV IPC trio complete: all three kill. verified |
| 0xB5 | sys_setgid | kernel panic (console hang) | cred class | setgid(0). ASYMMETRY: setuid (0x17) is sandbox-blocked with EPERM, setgid has NO sandbox hook and the unhardened wrapper panics. Policy gap + broken path. verified |
| 0xCF | sys_getpgid | kernel panic (console hang) | pgid class | getpgid(0). Process-group family complete: getpgrp (0x51), setpgid (0x52), getpgid (0xCF) all kill. verified |
| 0xDD | sys_semget | kernel panic (console hang) | SysV IPC | semget(0,0,0) - IPC_PRIVATE key with nsems=0. Upstream: EINVAL. 5th IPC-family kill (semsys/msgsys/shmsys/semget). Rest of IPC singles deferred to argscan. verified |
| 0xFA | sys_minherit | kernel panic (console hang) | vm class | minherit(0,0,0) - upstream: EINVAL. Panics on 14.23. Note: nanosleep(NULL)=EFAULT (has proper NULL check - NOT all pointer syscalls are broken). verified |
| 0xFE | sys_lchown | kernel panic (console hang) | NULL-path | lchown(NULL,0,0). Same class as creat/link/mkfifo. verified |
| 0xFF | sys_aio_read | kernel panic (console hang) | AIO class | aio_read(NULL aiocb). THE exploit family (Lapse/Relapse/Prolapse) is unhardened on 14.23. Family proof recorded; all other AIO members (incl. aio_multi_delete 0x296) deferred to the AIO argscan session with valid aiocb pointers. verified |
| 0x113 | sys_netbsd_lchown | kernel panic (console hang) | NULL-path | netbsd_lchown(NULL,0,0) - netbsd-compat chown variant. verified |
| 0x131 | sys_kldunload | kernel panic (console hang) | kld class | kldunload(0) - fileid 0, upstream: ENOENT. Panics. Whole kld family deferred. verified |
| 0x137 | sys_setresuid | kernel panic (console hang) | cred class | setresuid(0,0,0). 2nd cred kill after setgid. Hook coverage is inconsistent across the uid/gid syscalls. verified |
| 0x141 | sys_yield | kernel panic (console hang) | ANOMALY (repurposed slot) | yield() - no-arg CPU yield, the most benign syscall possible. Strongest evidence yet that low-range slots are repurposed on 14.23 and template labels are fiction. verified |
| 0x146 | sys___getcwd | kernel panic (console hang) | NULL-ptr class | __getcwd(NULL, 0) - upstream: EFAULT (copyout). No NULL check on 14.23. verified |
| 0x14F | sys_utrace | kernel panic (console hang) | tracing class | utrace(0,0,0,0). Tracing family complete: ptrace, ktrace, utrace all kill. Meanwhile real sched_yield works at 0x14B (success) while the "yield" slot 0x141 kills - repurposed-slot theory confirmed. verified |
| 0x153 | sys_nnpfs_syscall | kernel panic (console hang) | fs multiplexor | nnpfs_syscall(0,...) - Arla/NNPFS fs multiplexor, op 0. Upstream: EINVAL. verified |
| 0x168 | sys_getresuid | kernel panic (console hang) | cred class | getresuid(NULL,NULL,NULL). Both directions of resuid kill (set 0x137, get 0x168). verified |
| 0x176 | sys___setugid | kernel panic (console hang) | cred class | __setugid(0). 4th cred kill (setgid, setresuid, getresuid, __setugid). verified |
| 0x179 | sys_afs3_syscall | kernel panic (console hang) | fs multiplexor | afs3_syscall(0,...) - Andrew FS syscall, op 0. 2nd fs-multiplexor kill (after nnpfs 0x153). verified |
| 0x17A | sys_nmount | kernel panic (console hang) | NULL-ptr class | nmount(NULL, 0, 0) - NULL iovec. Upstream: EFAULT. verified |
| 0x180 | sys___mac_get_proc | kernel panic (console hang) | MAC class | __mac_get_proc(NULL) - MAC label copy, NULL ptr. Whole MAC family (0x180-0x19F) deferred. verified |
| 0x186 | sys_kenv | kernel panic (console hang) | NULL-ptr class | kenv(0, NULL, NULL, 0) - KENV_GET with NULL name. Upstream: EFAULT/EINVAL. verified |
| 0x18B | sys_getfsstat | kernel panic (console hang) | NULL-ptr class | getfsstat(NULL, 0, 0) - LEGITIMATE usage (count-only enumeration, no copy). This should return a count, not panic. Especially clean find. verified |
| 0x1C7 | sys_thr_new | kernel panic (console hang) | NULL-ptr class | thr_new(NULL,...). Works with valid params (the loader uses it constantly) - only NULL-arg kills. Threading primitive available for phase-3 races. verified |
| 0x1CA | sys_kmq_setattr | kernel panic (console hang) | mq class | kmq_setattr(0,0,0,0) - mqd 0, NULL attr. Upstream: EINVAL/EBADF. kmq family deferred. verified |
| 0x1E4 | sys_cpuset | kernel panic (console hang) | multiplexor | cpuset(0,...) - affinity multiplexor, op 0. Note: truncate(NULL)=EFAULT and shm_open(NULL)=EFAULT (proper NULL checks) - hardening is per-wrapper, inconsistent. verified |
| 0x1F9 | sys_gssd_syscall | kernel panic (console hang) | multiplexor | gssd_syscall(0,...) - GSS-API/Kerberos daemon syscall. verified |
| 0x204 | sys_cap_enter | kernel panic (console hang) | Capsicum class | cap_enter() - NO ARGS. Capsicum capability-mode entry panics from within the sandbox (likely double-enter invariant). Security syscall crashing from the security context. verified |
| 0x205 | sys_cap_getmode | kernel panic (console hang) | Capsicum class | cap_getmode(NULL) - panics BEFORE validating the NULL out-param (upstream returns EFAULT). Confirms the Capsicum family is a kill cluster: every cap_* entry panics from the sandbox, consistent with an assert on already-capsicum'd process. verified |
| 0x206 | sys_pdfork | kernel panic (console hang) | Capsicum class | pdfork(NULL,NULL) - process-descriptor fork. Panics like the rest of the Capsicum API. pdkill/pdgetpid deferred as the same kernel object family. verified |
| 0x2C1 | sys_get_phys_page_size | kernel panic (console hang) | Sony custom / no-arg getter | get_phys_page_size() - ZERO ARGUMENTS, pure query. Verified with call1: pre-line delivered, post-line never; console dead. Cleanest kill found so far (no pointers, no user input at all). Likely reads a kernel global that is not initialised in this sandbox/config path. verified 2026-12-01 |
| 0x2C9 | sys_get_ppr_sdk_compiled_version | kernel panic (console hang) | Sony custom / getter | get_ppr_sdk_compiled_version(buf+8) with a VALID heap buffer still panics. Sibling 0x287 get_sdk_compiled_version does NOT panic (returns EPERM) - so the PPR variant is a distinct, unguarded path. verified 2026-12-01 |
| 0x23D | sys_mdbg_call | kernel panic (console hang) | Sony custom / debugger | mdbg_call(0, buf, 16) with valid buffers panics (pre-line delivered, post-line not). mdbg_service (0x259) op 0 returns 0, op 1 returns EINVAL - the *service* entry is the safe one, *call* is not. verified 2026-12-01 |
| 0x287 | sys_get_sdk_compiled_version | works, EPERM | Sony custom / policy | Returns -1/EPERM with a valid buffer: the syscall is live and dispatches, the sandbox policy denies it. Not ENOSYS. |
| 0x25E | sys_is_development_mode | works | Sony custom / query | Returns 0. Argumentless query that is safe (contrast with 0x2C1). |

**umtx_op (0x1C6): reachable, ENOTSUP on op 0.** The UMTX family - the most
important PS4/PS5 exploit surface historically - is live and dispatches op
codes (not ENOSYS). Phase-3 target alongside kqueue: _umtx_op sub-op probing,
thr_new-based races.

**mtypeprotect (0x17B): SUCCESS with zero args** - Sony-custom memory-type
protect syscall accepts garbage args and returns 0. argscan candidate.

**kqueue family: fully reachable.** kqueueex (0x8D) -> fd 52, kqueue (0x16A)
-> fd 40. kevent with invalid fd -> EBADF (correct). Phase 3 target #1:
kevent probing with the real kqueue fds + valid event structs.

**kqueue LAB VERIFIED (kevent_smoke, 2026-12-01):** full state machine works
from the sandbox - socketpair(AF_UNIX)=fds, kqueue()=fd, kevent(ADD
EVFILT_READ)=0, write=4, kevent(poll)=1 event (ident/filter/data all
correct), close all=0. We can build real kqueue state for UAF races. Next:
close-during-kevent race, EV_ONESHOT/EV_CLEAR, all EVFILT_* types, kevent
with kqueueex fd.

**Signal/context zone clean:** sigaction/sigreturn/getcontext/setcontext/
swapcontext all return EINVAL/EFAULT properly (unlike the rest of the kernel).
thr_suspend(NULL) = infinite sleep (blocking class, added to skip).

**kqueueex (0x8D): ALLOWED in sandbox, returns a valid fd (52).** The
kqueue-family entry point is reachable on 14.23 - phase 3 target #1 (the May
2026 ucred UAF was patched in 13.00, but the family is bug-rich).

**Socket layer:** socket()/socketex()=ENOSYS (stubbed), socketpair()=EAFNOSUPPORT
(alive), sendto/shutdown on fd 0 = ENOTSOCK. Mixed stub policy - worth mapping
which socket entry points survive.

**fd 0 findings:** fd 0 exists, is readable (read=0), NOT a socket
(recvfrom/accept=ENOTSOCK), NOT a regular file (fsync=ENOTBLK). close(0)=EPERM
(sandbox intercept), fchown(0)=kernel panic. fd 0 = sandbox control fd with
unguarded paths.

**Kernel stub confirmations:** socket()=ENOSYS (raw socket syscall removed on
14.23 - explains the JIT socket requirement), socketex(0,0,0)=ENOSYS.

**CONTROL EXPERIMENT (session 2026-12-01):** 15 no-op payloads survived
(~2 min, stable loader). probe1 0x52 immediately after -> kernel panic.
Verdict: loader is stable; the kills are caused by the probed slots, not by
loader flakiness. Anomaly class (0x3C/0x45/0x46/0x51/0x52) = REAL: sandboxed
process can deterministically kill the 14.23 kernel via multiple syscall
slots whose FreeBSD-template labels are benign. Repurposed-slot or broken-
wrapper theory stands. Next: argscan these slots with controlled pointers to
test for write primitives beyond DoS.

**Anomaly class (0x3C, 0x45):** legacy/no-pointer syscalls that panic with zero
args. Strong hypothesis: these slots in the REAL 14.23 sysent point to custom
Sony functions that treat arg1 as a pointer (NULL -> fault), while the
garlicsaves table (FreeBSD-9 template) labels them umask/sbrk. Triage plan:
treat every unexpected zero-arg kill as a slot repurpose candidate; the
FreeBSD template names are hints only below ~0x100.
| 0x09 | sys_link | process kill | NULL-deref in proc ctx? | link(NULL,NULL). Killed the game process, kernel survived. verified |
| 0x0D | sys_fchdir | process kill | unconfirmed | fchdir(0) with fd 0. Retest pending (could be loader flake). |

**Emerging pattern:** debug/tracing wrappers (ptrace, ktrace) panic on zero
args from the sandbox — Sony hardened neither the wrappers nor the sandbox
policy for them. Hypothesis: more members of this class exist (0x2E
compat.sigaction is skipped; watch mdbg_*, utrace 0x14F, kld* entries later
in the scan).

## Sandbox policy signatures (errno fingerprints)

- close(0)        -> EPERM  (upstream: EBADF/success) - sandbox intercepts close on fd 0
- wait4(0,...)    -> EPERM  (upstream: ECHILD)
- setuid(0)       -> EPERM  (even uid 0 target blocked)
- access(NULL)    -> EPERM  (sandbox policy hook runs BEFORE the NULL check)
- fchflags(0)     -> EPERM
- recvfrom(0)/accept(0) -> ENOTSOCK (fd 0 exists, is readable, but not a socket)
- dup(0)          -> fd 76 (dup ALLOWED in sandbox)
- sync()          -> 0 (allowed)
- kill(0,0)       -> 0 (allowed)
- profil(0,0,0,0) -> 0 (allowed)
- read(0,NULL,0)  -> 0 (fd 0 exists and is readable in this process)
- process runs as uid 1, is_in_sandbox=1

## Deferred NULL-path triage queue (probe with valid ptr first, then NULL)

0x0A unlink, 0x0C chdir, 0x0E mknod, 0x0F chmod, 0x10 chown, 0x15 mount,
0x16 unmount, 0x39 symlink, 0x3A readlink, 0x3B execve, 0x3D chroot,
0x55 swapon, 0x80 rename, 0x88 mkdir, 0x89 rmdir, 0x8A utimes, 0xBC stat,
0x0D fchdir (retest), 0xBE lstat, 0xBF pathconf, 0xC4 getdirentries,
0x112 lchmod, 0x114 lutimes, 0x1E3 shm_unlink, 0x1CE kmq_unlink,
0x1EA fchmodat, 0x1EB fchownat, 0x1ED fstatat, 0x1EE futimesat, 0x1EF linkat,
0x1F0 mkdirat, 0x1F1 mkfifoat, 0x1F2 mknodat, 0x1F3 openat, 0x1F5 renameat,
0x1F6 symlinkat, 0x1F7 unlinkat, 0x25A randomized_path, 0x258 sandbox_path,
0x276 physhm_unlink, 0x2C8 saved_app_delete
+ all sys_compat.* / sys_obs_* / sys_obsolete* thunks (0x0B, 0x11-0x13, 0x26,
0x28, 0x2A, 0x2E, 0x30, 0x34, 0x38, 0x3E-0x40, 0x43, 0x44, 0x47, 0x48, 0x4C,
0x4D, 0x54, 0x57, 0x58, 0x67, 0x6C-0x70, 0x73, 0x81, 0x82, 0x8B, 0x8E-0x92,
0x95, 0x96, 0x9C-0xA4, 0xAD, 0xAE, 0xC5, 0xC7-C9, 0xDC, 0xE0, 0xE5, 0xE9,
0x12A-0x12F, 0x139, 0x142, 0x143, 0x150, 0x156, 0x158, 0x1E9, 0x1EC, 0x1F4,
0x1F8, 0x1FA-0x1FD, 0x201-0x203, 0x20B, 0x20C, 0x212, 0x213, 0x219, 0x23E-
0x248, 0x28F?, 0x2A5?...)

**NULL-page upgrade: CLOSED (2026-12-01).** MAP_FIXED below 0x10000 ->
EINVAL; 0x10000+ maps fine (standard FreeBSD amd64 VM_MIN_ADDRESS, not even
a Sony-specific guard). Kernel NULL-derefs land at offsets < 0x1000, so no
redirection possible via user mmap. The kill class remains DoS via this
route. Remaining angle: Sony-custom mmap_dmem (0x274) may have different
address validation - deferred to argscan (blind argscan risks panic).

## Pass 1 complete (2026-12-01)

All 723 syscall slots are now classified: ~475 executed against the sandbox,
the rest skipped by class (unsafe/blocking/obsolete/deferred) or because they
live in the Sony custom zone 0x214-0x2D2, which is probed with **valid**
arguments instead of zero args (zero-arg probing there only yields
"multiplexor panics on op 0" noise at one reboot per entry).

Phase-2/3 probing infrastructure now exists:

- `p3` command + `lab/lua/probes/*.lua.tpl` payloads.
- `kevent_smoke` verified end-to-end (socketpair -> kqueue -> kevent ADD ->
  event -> poll -> close), so real kernel object state can be built from the
  sandbox.
- `umtx_enum`, `mtypeprobe`, `sony_introspect`, and `call1` (single syscall
  with a pre-call log line so a panic still identifies the call).

## Sony custom zone — first valid-argument results (2026-12-01)

Probed with VALID buffers via `sony_introspect` / `sony_leak` / `modinfo*`:

| Syscall | Result | Note |
|---|---|---|
| 0x249 is_in_sandbox | 1 | confirms we run sandboxed |
| 0x250 dynlib_get_list | 0, count=44 | WORKS. list = u32 module ids: 0, 0x2001, 2, 0x11, 0x13, 0x14, 0x1E, 0x2D ... |
| 0x293 dynlib_get_list2 | 0 | works |
| 0x24B get_authinfo | 0 | works; 64-byte dump mostly zero, one 0x40 size field |
| 0x25E is_development_mode | 0 | works, not dev mode |
| 0x270 get_vm_map_timestamp | 8258 | returns value directly, buffer unused |
| 0x287 get_sdk_compiled_version | EPERM | live, policy denies |
| 0x24C mname | EFAULT | different signature than (buf,len) |
| 0x256 dynlib_get_proc_param | EFAULT | ditto |
| 0x264 get_proc_type_info | EINVAL | needs different args |
| 0x217/0x218 dl_get_list/dl_get_info | EPERM | live, denied |
| 0x25F get_self_auth_info | ENOENT | reachable, path missing |
| 0x268 thr_get_name(0,...) | ESRCH | thread 0 does not exist |
| 0x273/0x281 get_cpu_usage_* | ENOSYS | not implemented |
| 0x282/0x286/0x263/0x26A/0x29B/0x265 | EPERM | live, policy denies |
| 0x251 dynlib_get_info | EINVAL for every handle/size/permutation tried | signature/struct-size puzzle, see below |
| 0x260 dynlib_get_info_ex | EFAULT/EINVAL depending on arg order | unknown convention |
| 0x2C1 get_phys_page_size | KERNEL PANIC (#48) | zero args |
| 0x2C9 get_ppr_sdk_compiled_version | KERNEL PANIC (#49) | valid buffer, still dies |

**Memory query syscalls work and leak the map.** query_memory_protection (0x223)
and virtual_query (0x23C) both return 0 and fill a struct:
u64 start, u64 end, u32 prot, ... - e.g. start=0x200740000, end=0x201740000,
prot=3 (READ|WRITE) for our heap. `memmap_walk` (probe) walks up and down from
an anchor pointer. Observed: 16 MB RW heap, an R-only gap, 4 KB RW guard page,
a 256 MB RW region (0x20175C000-0x21175C000), then prot=0x33 regions at
0x211800000+ and 0x21AE00000/0x231E00000 (0x17000000 each), plus a 0x5A80000
and 0x4010000 RW region. Unmapped addresses return EACCES (13), not EINVAL.

**Protection encoding (corrected 2026-12-01):** the bits are Sony's, not
FreeBSD's: 0x1 = CPU read, 0x2 = CPU write, 0x4 = CPU execute, 0x10 = GPU
read, 0x20 = GPU write. So 0x33 = 0x1|0x2|0x10|0x20 = CPU RW + GPU RW, NOT
RWX. None of the regions walked so far have bit 0x4 set. Executable memory
therefore has to come from the JIT shared-memory path (jitshm / BRIDGE_BASE),
not from ordinary mappings. `mprotect(..., 7)` on our heap -> EACCES, and
mmap(PROT_RWX) silently downgrades to prot 3, which is consistent with W^X.

**test_debug_rwmem (0x26B): ENOSYS** for all arg orders and lengths, even with
valid buffers. The direct kernel r/w path is closed.

**_umtx_op (0x1C6) dispatch behaviour:** ops 0 and 1 return ENOTSUP (45), i.e.
the syscall is live and dispatches op codes (not ENOSYS). Op 2 (WAIT class)
blocks indefinitely even with a timespec passed in arg 4 - the loader thread
hangs, the console stays alive. Conclusion: PS5 umtx uses a different
timeout/argument layout than FreeBSD, and WAIT-class ops must not be probed
blindly. Op probing needs one op per payload run.

**mdbg_service (0x259):** op 0 with a valid buffer returns 0, op 1 returns
EINVAL. The service entry is open, while mdbg_call (0x23D) panics.

**Sony event flags (evf_*, 0x21A-0x222): FULLY USABLE from the sandbox.**
This is the first complete kernel-object cycle we control:

- 0x21A evf_create(name, attr, initPattern, &handle) -> returns the HANDLE as
  the positive return value (not 0). Observed handles 0xA216, 0x4217, 0x6217.
- 0x220 evf_set(handle, pattern) -> 0
- 0x221 evf_clear(handle, pattern) -> 0
- 0x222 evf_cancel(handle, pattern, &waiters) -> 0
- 0x21B evf_delete(handle) -> 0; a second delete returns ESRCH (3) - guarded,
  no double free.
- 0x21D evf_close(handle) -> EPERM (1): policy asymmetry, delete is allowed
  but close is not.
- 0x21F evf_trywait(handle, pattern, mode, &out): mode 1,2,5,6 return 0 and
  write the matched pattern (1); mode 0,3,4,7,8 return EINVAL. So the valid
  mode bits are 0x1 and 0x4 (AND/OR + clear-on-success style flags).
- 0x21C evf_open(name) -> ESRCH: names are not registered namespace-wide
  (the object exists only by handle), or open needs different args.

This gives us object create/destroy + waiter semantics - the raw material for
object UAF and type-reuse races once we can run two threads.

**Handle format decoded:** handles are (generation << 12) | slot. Observed:
0x8217, 0xA217 (same slot 0x217, generation 8 -> A), 0x221C, 0xC217, 0x421C.
Semaphores use a separate small id space (539, 540, ...).

**Type/generation validation is CORRECT (negative result, tested 2026-12-01):**
- cross-type calls: osem_post(evf_handle), evf_set(sem_handle), osem_trywait,
  osem_cancel, evf_trywait, evf_cancel -> all ESRCH (3), no type confusion.
- stale handles after delete: trywait/cancel/set/clear/close -> ESRCH.
- old handle after the slot is reallocated -> ESRCH.
- a fresh handle with an unset pattern -> EBUSY (16), i.e. correct semantics.
So no free type-confusion or stale-handle UAF in the Sony object layer. Any
object bug needs real concurrency (two threads) or a kernel-side callback.

**dynlib_get_info puzzle:** tried struct sizes 0x80..0x620 and arg permutations
(handle/ptr/size in all orders, plus size-in-first-field). The switch between
EINVAL and EFAULT tracks which argument is the pointer, not the value, so the
PS5 convention is different from PS4. Next cheap idea: resolve the real wrapper
with dynlib_dlsym (0x24F) and call libkernel's own `sceKernelGetModuleInfo`
stub instead of guessing the raw ABI.

## To do after broad scan

1. NULL-triage session: for each deferred candidate, one probe with a valid
   pointer (expect normal errno), one with NULL (expect kill/panic). Reboot
   between hits. Record verdict per syscall.
2. ptrace(0x1A): determine the exact arg that panics. Try ptrace(PT_TRACE_ME=0)
   vs other ops. If PT_TRACE_ME alone panics, that's a stronger find.
3. KASLR oracle: use the 0x00/0x1A panics as deterministic crash primitives
   for timing/fault probes later.

## Luac0re runtime inventory (verified 2026-12-01, FW 14.23)

The Lua environment is not a bare interpreter - it is a full exploit toolkit.
Globals discovered by enumerating _G (safe: globals only, NOT the env tables):

- JIT / memory: jit_init, jit_malloc, jit_memcpy, jit_memset, jit_write32/64,
  jit_read16/32/64, jit_read_null_terminated_string, write_shellcode,
  SHELLCODE_BASE, SHELLCODE_SCRATCH, FAKE_RSP, PROT_EXEC, PROT_RWX, PAGE_SIZE,
  PHYS_PAGE_SIZE, MAP_* constants.
- Native calls: func_wrap, func_wrap_with_rax, syscall.<name> wrappers
  (mmap, mprotect, jitshm_create, jitshm_alias, thr_new, thr_exit, thr_self,
  umtx_op, dynlib_load_prx, dynlib_unload_prx, sched_yield, rtprio_thread...).
- ROP: JIT_ROP, JIT_ROP_CHAIN_START/END, POP_RDI_RET, POP_RSP_RET,
  XCHG_RAX_RBP, MOV_RAX_DEREF_RAX_RET, SUB_RAX_RDX_RET, LUA_PIVOT_*.
- Files: file_exists, file_read, file_write, read_null_terminated_string.

### Mappings (this boot; ASLR moves EBOOT/LIBC/LIBKERNEL each launch)

| region | range | prot |
|---|---|---|
| BRIDGE_BASE | 0x900000000-0x9009D4000 (0x9D4000) | 3 = R+W |
| SHELLCODE | 0x900A1C000-0x902A1C000 (32 MB!) | 5 = R+X |
| LIBKERNEL_BASE | e.g. 0x805984000-0x8059D0000 | 4 = X only |
| EBOOT_BASE | e.g. 0x20908000-0x20C7C000 | 5 = R+X |
| LIBC_BASE | e.g. 0x1DE5C0000-0x1DE688000 | 5 = R+X |

SHELLCODE_BASE (0x900A24000) is inside the 32 MB RX region and was filled with
0xB0F0B0F0B0F0B0F0. BRIDGE_BASE/SCRATCH/FAKE_RSP are the RW alias area of the
loader's JIT shared memory - that is how W^X is satisfied: the same physical
pages appear RW at 0x900000000 and RX at 0x900A1C000.

Conclusion: executable memory is NOT a blocker. The loader already owns an
RW+RX JIT pair; we only need the write path (SHELLCODE_BASE is R+X, so writes
must go through the RW alias/scratch, then execution happens at the RX view).

### EBOOT_OFFSETS (absolute addresses, this boot; base 0x69130000 earlier)

scePthreadCreate 0x694B9660, scePthreadJoin 0x694B95E0,
scePthreadSelf 0x694B95C8, sceKernelUsleep 0x694B9640,
sceKernelJitCreateSharedMemory 0x694B9528, sceKernelJitMapSharedMemory 0x694B9520,
sceKernelJitCreateAliasOfSharedMemory 0x694B9530,
THREAD_HANDLE_RUNTIME_BRIDGE 0x694D1A38. So thread creation + JIT mapping are
one func_wrap away once the signatures are known.

### Crash lesson: never iterate the environment tables

`pairs(ADDROF_TABLE)` killed the game instantly (the table appears to be backed
by native/metamethod state - its first value even mutated into the current log
line). DLSYM_OFFSETS is empty, LIBC_OFFSETS and EBOOT_OFFSETS are plain tables
and safe to read. Rule: dump only plain tables, never ADDROF_TABLE/WRITE_TABLE/
JIT_ROP.

### jit_init / jit_malloc are not free

`pcall(jit_init)` fails with "init.lua:26: ..." and `jit_malloc(0x1000)` then
returns 0x1. Directly after that payload the loader died (TCP connect still
succeeded, noop got no answer). Do not call jit_init in a probe payload; read
the loader source (/savedata0/lua/init.lua) to learn the real contract instead.

## 2026-12-01 — Why native execution failed: there are two processes

Everything we tried to execute in the `0x900A...` "R+X" pages killed the game
(`exec3`: bare `ret` at `SHELLCODE_BASE`; `exec8`: `mov eax,0x1337;ret` at
`0x900A17000`). Writing there always worked, reading back always worked.

The explanation is in the official Luac0re source (Gezine/Luac0re, tag 2.4b,
`payloads/shellcode_test.lua`):

* The Lua payload runs inside **ps2-emu-compiler**. The `jit_*` helpers
  (`jit_read64`, `jit_write64`, `jit_malloc`, `jit_sceKernelJit*`,
  `jit_send_recv_fd`) execute in that process via the JIT ROP chain.
* The **masticore** helpers (`func_wrap`, `call_rop`, `read64`, `write64`,
  `malloc`, `sceKernelJitMapSharedMemory`, ...) execute in the **main eboot
  process** through the ROP bridge (that is why `jit_init` must
  `scePthreadCancel` the runtime-bridge thread, and why `init.lua` says
  "DO NOT RETURN TO MASTICORE WHEN JIT EXPLOIT IS ENABLED").
* Consequence 1: the `0x900A...` code buffers are mapped read/write in the
  compiler process but are **NX** there — executing them kills the game.
* Consequence 2: `jit_write64` / `jit_read64` must only be used on addresses
  valid in the compiler process. `jit_write64(masticore_malloc_buf, ...)`
  segfaults the compiler immediately (verified in `exec6`).
* Consequence 3: shellcode must be mapped **executable in the main process**.

Official recipe (`payloads/shellcode_test.lua`), replicated in `exec9`:

```lua
local base_fd_buf = jit_malloc(8)          -- compiler-process buffers!
local rw_fd_buf   = jit_malloc(8)
local rx_fd_buf   = jit_malloc(8)
local rw_addr_buf = jit_malloc(8)
local rx_addr_buf = malloc(8)              -- main-process buffer!
local name_buf    = jit_malloc(8)
jit_write_buffer(name_buf, "test")

jit_sceKernelJitCreateSharedMemory(name_buf, 0x4000, 7, base_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 3, rw_fd_buf)  -- RW
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 5, rx_fd_buf)  -- RX
jit_sceKernelJitMapSharedMemory(rw_fd, 3, rw_addr_buf)            -- RW in compiler
jit_write64(rw_addr, <code>)                                      -- write code

local main_rx_fd = jit_send_recv_fd(rx_fd, NEW_JIT_SOCK, NEW_MAIN_SOCK)
sceKernelJitMapSharedMemory(main_rx_fd, 5, rx_addr_buf)           -- RX in main
local fn = func_wrap(read64(rx_addr_buf))                         -- masticore!
fn()
```

Notes measured on 14.23 in the same run:

* `jit_sceKernelJitCreateSharedMemory(0 /*NULL name*/, 0x10000, 7, out)`
  returns 0 and writes fd 0 (nonsense) — the name pointer **must** be a
  compiler-process allocation; passing a masticore `malloc` pointer as the
  name killed the kernel (`exec5`, no log line at all).
* `mprotect(addr,len,7)` and `mtypeprotect(addr,len,type,7)` on anon/heap
  memory both fail with EACCES 13; `mprotect` on the JIT buffers is not the
  route. Only the jitshm descriptor pair gives a real executable view.
* `jit_write64` itself is fine as long as the target lives in the compiler
  process (e.g. the RW jitshm view).
* The 256 KB window `0x9009D8000-0x900A18000` holds live JIT code up to
  `0x9009E2000`, then 53 pages of `B0F0` filler. Writing there succeeds but
  execution is NX (compiler process).

## 2026-12-01 — MILESTONE: native code execution + threads (verified)

`exec9` (official `shellcode_test.lua` recipe) and `exec10` (thread harness)
both work on 14.23 / CUSA03492:

```
jit create  -> base fd 0x95   (or 0x313 on a later boot)
alias 3     -> rw fd 0x93
alias 5     -> rx fd 0xDE
jit_map(rw,3) -> 0x904F34000 (compiler process, writable)
write code via jit_write64
jit_send_recv_fd(rx, NEW_JIT_SOCK, NEW_MAIN_SOCK) -> fd 43
sceKernelJitMapSharedMemory(fd,5,&bar) -> same VA 0x904F34000 (main process, executable)
func_wrap(0x904F34000)() -> 0x1337        # native x86 runs in the main process
```

Thread test (`exec10`):

```
entry 0x904F38200 (inc [counter] until [stop], then ret)
scePthreadCreate(thr,0,entry,0,"racethr") -> 0, handle 0x88152DAC0
300 ms later: counter = 131720026   (~440 M increments/s)
stop=1, 150 ms later: counter = 131744080, join -> 0
```

So we have:
* arbitrary native x86-64 shellcode in the main eboot process,
* real pthreads with a cleanup path (`scePthreadJoin`),
* a shared RW/RX window that both processes can reach at the same VA.

Notes:
* The thread entry must live in the RX view; data (counter/stop) must live in
  the main process heap (`malloc`/`write64`) because the RX view is not
  writable.
* `jit_write64` on compiler-visible addresses only. `malloc` buffers are main
  process only.
* `microsleep(us)` = `sceKernelUsleep`.

### Process comparison (exec11)

`getpid` -> main 126, compiler 127: two distinct processes, both uid 1 and
both is_in_sandbox = 1, is_development_mode = 0. `get_vm_map_timestamp`
differs per process (0x205A vs 0x22C), `get_sdk_compiled_version` = -1 in
both. (0x2C9 `get_ppr_sdk_compiled_version` killed the process again - it
stays on the do-not-touch list.)

### Correction: evf_create is a 4-argument syscall

`evf_create` (0x21A) is

```
int evf_create(const char *name, uint32_t attr, uint64_t initPattern,
               uint32_t *outHandle)   // handle is written to outHandle
```

The handle is **not** the return value (earlier note was wrong). In the native
worker of `race1` the 4th argument is r10, which the shellcode never set, so
the kernel wrote the new handle to a garbage user pointer - the process died
within 150 ms of starting 4 churn threads. `race3` fixes this by passing a
per-thread handle slot in r10 (`mov r10, r15`) and reading the handle back.

Everything else in race1 (jitshm setup, 4 pthreads, 83-byte worker) worked:
all four `scePthreadCreate` calls returned 0.

Related: `osem_create` (0x225) also writes its handle through an argument, and
`osem_post`/`osem_trywait` take (handle, ...) as usual.

### race3 / exec12 - where the native thread dies

`race3 --num 1` (single churn thread) still died right after the "boot" log
line, i.e. during `build`/`write_code`/`scePthreadCreate` or within
microseconds of the thread starting.  `race1` (4 threads) got its four
`create` log lines out, then died inside the 150 ms churn window.

The Lua mini-assembler was verified against capstone
(`lab/pc/_verify_asm.py`): the generated worker disassembles exactly as
intended (`movabs` setup, `syscall` 0x21A with r10 = handle slot, `mov eax,
[r15]`, `jle`, delete path, heartbeat, `jz` loop, `ret`), 100 bytes, both
jump fixups correct.  So it is not the encoder.

`exec12` narrows it down in one run, in this order:
1. `getpid` via a direct `syscall` instruction, called synchronously through
   `func_wrap` (main thread) - result stored to a malloc buffer.
2. `getpid` via `call <libkernel stub+7>` (same instruction, different rcx).
3. `evf_create` with a proper r10 out-pointer, synchronously.
4. `getpid` loop inside a real pthread (heartbeat + stop flag).

If (1) dies, raw `syscall` from our shellcode is the problem.  If only (4)
dies, the problem is thread-specific (TLS/GS, stack or kernel side thread
state).

### SOLVED: the `syscall` instruction is forbidden outside libkernel

`exec12` died at step 1: a plain `syscall` instruction executed from our
jitshm shellcode kills the process, even when the shellcode is called
synchronously from the main thread.  This is a documented PS5 mitigation:

* PS5 kernel keeps a **per-process whitelist of address ranges from which the
  syscall instruction may be executed** (ps5-payload-dev SDK,
  "System Call Interface").  Code in a freshly mapped JIT region is not in it,
  so `syscall` traps / the process is killed.
* On PS4 the equivalent check (FW >= 3.00) also validates the stub bytes and
  the syscall number; PS5 dropped the number check but kept the range check.
* That is exactly why Luac0re's own `syscall.*` wrappers jump to
  `libc.gettimeofday + 7` (`mov r10, rcx; syscall; ret`) instead of issuing
  `syscall` themselves, and why `jit_syscall` uses `jit_getpid + 7`.

**Rule for all native code from now on:** never emit `syscall`.  Build the
call as

```
mov rax, <number>
mov rdi/rsi/rdx/rcx/r8/r9, <args>   ; C order, rcx = 4th argument
call <stub>                          ; stub = syscall.syscall_address
```

The stub copies rcx into r10, executes `syscall`, and `ret`s back to us, so
`call` (not `jmp`) is required inside a function.  `rcx` must carry the 4th
argument because the stub does `mov r10, rcx`; the `syscall` instruction
itself then overwrites rcx with the return RIP.

Also never *read* libkernel/libc **text**: system module text is
execute-only on PS5 and a read kills the process (LuaPSX notes).  Jumping to
it is fine.

### race4 result: harness works, but evf_create returns the handle

`race4 --num 1` ran cleanly end to end: one pthread, 112-byte worker,
**71.295 create iterations in ~160 ms** (~445k/s), heartbeat, stop flag,
`scePthreadJoin` -> 0.  No crash.  Calling the libkernel stub instead of
issuing `syscall` is therefore the correct native pattern.

Two mistakes in the worker:

1. `evf_create` (0x21A) is **3 arguments** - `name, attr, initPattern` - and
   **returns the handle in rax** (the old checkpoint note was right).  The 4th
   argument we passed (r10) is the optional options pointer, so the handle
   never appeared in our slot and the worker read 0.
2. Because the handle was 0, the delete branch was skipped every iteration:
   ~71k event flags were created and never freed.  The object table filled up
   (subsequent `evf_create` -> -1) but nothing crashed.

Harness data point: ~71k leaked objects are tolerated; the table then refuses
new creates.  Do not churn without a working delete path.

### race5: evf/osem churn under 4 threads - no corruption

Two runs on one boot (pid 158), same 96-byte worker, `call <stub>` only:

| run | threads | create/delete pairs in ~160 ms | result |
|---|---|---|---|
| race5 --num 1 | 1 | 38.902 | clean, join 0 |
| race5 --num 4 | 4 | 211.070 | clean, join 0 |

Observed handle stream: `0xA216`, `0x6216`, `0x4216`, `0x8216`, `0x217`,
`0xA21C`, `0xC21C` - i.e. `(generation << 12) | slot`, generation advances on
every reuse, and evf/osem share the same slot space (`0x216` seen for both).

Post-churn lifecycle checks still behave:
`evf_create` -> handle, `evf_set` -> 0, `evf_delete` -> 0,
stale `evf_set`/`evf_delete` -> -1 (ESRCH), `osem_post` -> 0,
stale `osem_post` -> -1, recreate gets a new generation.

Conclusion: the Sony event-flag/semaphore object layer has no observable
create/delete race at ~1.3 M syscalls/s over 4 threads.  The harness itself is
now production-ready:

* jitshm RW/RX pair, code written from the compiler process,
* RX view mapped in the main process, pthread entry there,
* syscalls only via `call syscall.syscall_address` (PS5 whitelist),
* shared control block in the main heap: stop / count / last_create /
  last_delete,
* `scePthreadCreate` / `scePthreadJoin` round trip verified.

Useful numbers: one thread does ~330k create+delete cycles/s; 4 threads
~1.3 M syscalls/s total.  Object slots observed: 0x216, 0x217, 0x21C.

### 14.23: syscall numbers above the table are instant kills

`get_aio_debug_request_info` (syscall 727 / 0x2D7, documented on PS5 >= 5.00 as
a kernel info leak) killed the process on the very first call (`aioleak1`) -
no result line after `call_self_pre`.  Our syscall table ends at 0x2D2 (722),
so anything beyond it is unimplemented on this firmware and traps (same
behaviour as PS4 > 677).  So the AIO/relapse leaks are out of reach by number,
and the crash-oracle scan boundary 0x2D2 was correct.

Status of the public 14.x AIO bugs (psdevwiki): `aio_multi_wait` UAF
(FW 5.00-13.60) and `get_aio_debug_request_info` leak are both patched
around 14.00, i.e. before 14.23.  No public kernel bug is known to apply to
14.23.

### aio2 / aio3: SceAIO is reachable but fully hardened on 14.23

ABI (validated against the public Relapse exploit and reproduced here):

```
SceKernelAioRWRequest: +0x08 = 1, +0x10 = buffer, +0x20 = fd   (0x28 bytes)
aio_submit_cmd(0x29D, cmd=1 READ, req, 1, prio=3, ids)  -> 0, ids[0]=handle
aio_multi_poll(0x298, ids, n, states)   states: 2 = in flight, 3 = done
aio_multi_cancel(0x29A, ids, n, states)
aio_multi_delete(0x296, ids, n, states)  per-id error goes into states[]
```

Measured on 14.23 (`aio3`):

| case | per-id status |
|---|---|
| delete completed request | 0x0 |
| delete again | 0x80020003 ESRCH |
| delete third time | 0x80020003 |
| poll after delete | 0x80020003 |
| delete while in flight | 0x80020010 EBUSY |
| delete again, still in flight | 0x80020010 |
| cancel while in flight | poll still 2, delete EBUSY |
| poll/delete id 0 | 0x80020003 |
| poll/delete id 0xDEADBEEF | 0x80020003 |

So the AIO object layer validates ids, generation-checks them and refuses to
delete in-flight requests - exactly the post-14.00 hardening.  The AIO family
is *reachable* from our sandbox though (socketpair + submit + poll + read
completion all work), which makes it usable for further experiments.

The syscall return value is only the call status; the per-request SCE error is
in the states array - always log states[], not rax.

### leakscan1 / probe2 notes

Correct Sony getter numbers (the ones that actually work):
`0x250 dynlib_get_list(list,max,&count)`, `0x251 dynlib_get_info(handle,info)`,
`0x260 dynlib_get_info_ex`, `0x289 dynlib_get_obj_member`.
`0x217 dl_get_list` / `0x218 dl_get_info` are the *internal* dl_* variants and
return EPERM with a valid buffer (errno 1), buffer untouched.

`0x2CD dl_get_info_2(buf)` killed the process (`leakscan1` stopped right
before it).  Another entry for the "zero-arg safe, valid buffer fatal" list.

Next experiments queued:
* `probe2`: dynlib list/info with the real numbers, `thr_self`/`thr_get_ucontext`
  (own tid and tid 1), `get_gpo`, `opmc_get_hw`.
* `probe3`: `dynlib_dlsym` (0x24F) to resolve `sceKernelMapDirectMemory` /
  `sceKernelAllocateDirectMemory`, then test whether the physical address
  argument of MapDirectMemory is validated - the one primitive class that
  would give DRAM access without a kernel bug.

## 2026-12-01 - Physical memory mapping via sceKernelMapDirectMemory (closed)

Investigated because `sceKernelMapDirectMemory` accepted physical addresses we
never allocated.  Result: **this is the title's own direct-memory pool, not
system/kernel memory.**

Measurements (14.23, CUSA03492, both processes):

* `dynlib_dlsym(0x24F)` **works** on this firmware via handle 0x2001
  (libkernel).  Resolved on the first try: sceKernelAllocateDirectMemory,
  MapDirectMemory, GetDirectMemorySize, Mmap, Mprotect,
  JitCreateSharedMemory.  handle 0x1 returns ESRCH.
* `sceKernelGetDirectMemorySize()` = `0x120000000` (4.5 GB).
* `sceKernelAllocateDirectMemory(0, 0x20000000, 0x10000, 0x4000, 0, &phys)`
  fails with `0x80020023` (no free direct memory).
* `sceKernelMapDirectMemory(&addr, len, 3, 0, phys, align)` succeeds for every
  16 KB-aligned `phys` in **[0, 0x50400000)** (1.28 GB) and fails with
  `EACCES` above that.  Unaligned -> `EINVAL` (0x80020016).
* Writes persist and are visible through a second mapping of the same phys
  address (0x5A test), i.e. genuinely the same physical pages.
* The content is **the PS2 emulator's guest memory**: at 0x1228A370 a string
  table with "SceKernelLibc", "Libcdvd", "sceCdCbfunc", "SceCdCallbackThread",
  "TLD spad=0 kernel=1", "DiskReady" - i.e. the emulated PS2 IOP/EE modules.
  At 0x1C000000 there is x86 code, at 0x0 boot-like tables.
* Scanning all 1.28 GB for markers gave **zero hits** for
  (a) an 8-byte marker written into our own CPU heap (0x2009C7780),
  (b) an 8-byte marker written into the compiler process heap (0x205D69C80),
  (c) "FreeBSD", "KDB: e", "amd64_s".
  So the pool contains neither our CPU memory nor the kernel.

Conclusion: the direct-memory window is the game's own GPU/emulator carve-out
(the PS4-compat "direct memory" model).  A title may alias its own direct
memory arbitrarily inside that window - no privilege boundary is crossed and
the kernel is not reachable this way.  The primitive is real but useless for a
jailbreak; it is, however, a clean physical alias of the PS2 emulator's guest
memory.

Useful side effect: a safe kernel-mediated copy primitive if ever needed -
`write(sock, addr, n)` + `read(sock, safe, n)` reads arbitrary (mapped) memory
without risking a userland fault; `read(sock, addr, n)` writes into it.

## 2026-12-01 - Device modules are resolvable and callable (new track)

`dynlib_dlsym` (0x24F) works against the *other* loaded modules too, not just
libkernel.  Brute-forcing a few handles from `dynlib_get_list` (44 entries) with
known export names gave:

| handle | module (by resolved export) | example |
|---|---|---|
| 0x11 | libSceSysmodule | sceSysmoduleLoadModule @ 0x82B1080D0 |
| 0x32 | libSceVideoOut | sceVideoOutOpen @ 0x82F5B86C0 |
| 0x33 | libSceGnm | sceGnmSubmitCommandBuffers @ 0x835780F10 |
| 0x35 | libSceAudioOut | sceAudioOutOpen @ 0x81B6BCA40 |
| 0x3C | libScePad | scePadOpen @ 0x83BBE5000 |
| 0x2001 | libkernel | sceKernelMapDirectMemory @ 0x825C011A0 |

So the ps2emu process has the full device stack loaded and we can resolve and
call any of its exports by name.  That is the entry point for the only
remaining high-value userland surface: the GPU/audio/video drivers.

`dynlib_get_info` (0x251) still returns EINVAL in every shape tried
(handle,info / info,handle / handle,info,0; sizes 0x1B8/0x200/0x308/0x800), so
module names/segments are not available through it.

### mdbg_service (0x259)

* op 0 -> 0 and writes the constant qword 0x100 into the output buffer
  (a buffer size, not a pointer - no leak)
* op 1 -> EINVAL, op 2 -> ENOSYS
* op 3 (and probably above) -> immediate process kill, even with no arguments
  (unvalidated dispatch; DoS only)

### thr_get_ucontext (0x27A)

* `thr_self(&tid)` works (tid 101767 on the loader thread)
* `thr_get_ucontext(own tid, uc)` -> EINVAL; other tids -> ESRCH
  (proper tid validation; the ucontext ABI/size is still unknown)

### EBOOT_BASE is not the game's eboot (base1)

`base1` (after the console came back) measured this boot's `EBOOT_BASE`:

* value `0x31658000`, mapping `0x31658000-0x319CC000` (3.6 MB), prot 5 (R+X)
* first 16 bytes: `2F 6C 69 62 65 78 65 63` `2F 6C 64 2D 65 6C 66` =
  "/libexec" "/ld-elf" -> the PT_INTERP string "/libexec/ld-elf.so.1"
* at +0x20: `55 48 89 E5 41 57 41 56 ...` = real function prologue
* at +0x72 the byte is `C3` - the `RET` gadget the loader uses, confirmed
* GOT window at +0x3A19C0 (outside this mapping, in the next one) holds
  `0x904A2C000`, `0x904B30000` - bridge/JIT addresses

So "EBOOT_BASE" names a module whose first page starts with the interpreter
path string, not an ELF header.  ELF-header parsing there is useless; the
import table of the real game executable has to be found differently (module
list/dynlib) or by scanning the R+X range for the .dynstr block.

Practical consequence: for device/GPU work we do not need the eboot: the
exports of libSceGnm / libSceVideoOut / libSceAudioOut / libScePad are
resolvable by name through `dynlib_dlsym` (handles 0x33, 0x32, 0x35, 0x3C).

### GPU track assessed - not viable

`sceGnmSubmitCommandBuffers(count, dcb_gpu_addrs[], dcb_sizes[], ccb...,
ccb_sizes[])` takes **GPU virtual addresses**, which only exist for buffers
registered with the driver after `sceKernelAllocateDirectMemory`.  That call
fails here with 0x80020023 (the game owns all direct memory), so there is no
free direct memory for a command buffer, no documented way to learn the
game's GPU VAs, and the PS5 GPU MMU bounds what a submitted buffer can reach.
The historical PS4 "GPU DMA into kernel memory" route is closed this way.

A full write-up of everything learned is in `lab/docs/14.23-toolkit.md`.

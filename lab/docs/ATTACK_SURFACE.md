# PS5 14.23 Kernel Attack Surface

What we know about each target, why it's interesting, and what the probes
should do. Prospero OS = FreeBSD 11/12-hybrid kernel under an AMD SVM
hypervisor. We reach the kernel from the ps2emu process via raw syscalls
(syscall trampoline at `syscall.syscall_address`).

Caveat: no public 14.23 kernel dump exists (XOM + encrypted SELFs; dumps
public only <= 13.60). All analysis below is upstream-source-guided and
behavioral.

## 1. AIO subsystem — TOP PRIORITY (patch history proves the class)

History:
- PS4/PS5 Lapse family exploits an AIO race. Relapse (<=13.60) is the same
  class. Prolapse targeted aio_multi_delete on 14.00/14.10 — died (author
  confirmed no corruption on PS5), and 14.20 patched the underlying TOCTOU
  anyway with a generation-ID + slot revalidation after the lock drop.

Why still interesting:
- Sony patched *one* function. FreeBSD aio.c is a maze of lock-drop/reacquire
  patterns: aio_read, aio_write, aio_waitcomplete, aio_return, aio_suspend,
  aio_fsync, aio_mlock, lio_listio (4 modes each = 16 paths), aio_cancel.
- PS5's aio is *modified* FreeBSD (that's how the Lapse bug got in).
- The fix pattern (gen-ID check) may not have been applied to sibling paths.

Probes:
- argscan every aio syscall number; specifically stress lio_listio with
  mode values, and aio_waitcomplete with crafted aiocb pointers.
- Race harness (Phase 5): two threads — one calling aio_multi_delete-style
  paths, one freeing/reallocating the aiocb. Needs the thread primitives
  (thr_new 455 / thr_create 430 ROP as per 14.10 research).

## 2. kqueue / kqueueex

History:
- sys_kqueueex ucred cr_ref overflow UAF (Gezine, May 2026, <=12.70, patched
  13.00) — 2^32 kqueueex calls overflowed a 32-bit refcount.
- FreeBSD kqueue CVE history: knote UAFs, EVFILT races, timerfd-ish leaks.

Why interesting: the ucred leak proves Sony's kqueue diverges from upstream
(hangs a ucred off the kqueue struct). Where there's one divergence, more
follow. kevent's EVFILT_* handlers (huge handler table, each with its own
lifetime rules) are classic UAF territory.

Probes:
- kqueueex with crafted flags (the old bug path — now patched, but the
  syscall still exists and may have new behavior).
- kevent with EVFILT combinations and odd ident/udata; watch for hangs
  (EVFILT_USER, EVFILT_AIO, EVFILT_TIMER).
- Stress create/destroy cycles (kqueue leak/refcount behavior).

## 3. umtx / _umtx_op

History: PS4's most exploited subsystem (UMTX 1.00-5.50, UMTX2 <=7.61, and
the Lapse/Relapse ancestors). FreeBSD umtx.c has ~40 sub-ops, many with
struct parsing from user pointers.

Why interesting: sub-op sprawl = audit gaps. The PS5 versions of UMTX_OP_*
and the 32-bit compat paths differ from upstream. Only a fraction was
publicly audited on 13.60/14.x.

Probes: enumerate sub-ops with crafted structs (owner pointers, pi/pv
flags, robust list heads). Timeout handling paths (absolute/relative
timeouts) are where FreeBSD historically leaks.

## 4. netinet6 (IPv6 ancillary data + extension headers)

History: CVE-2020-7457 (IPV6_2292PKTOPTIONS UAF, PS5 <=4.51) — the first
public PS5 kernel exploit. TheFloW's PPPwn (<=9.40?) attacked the PPPoE
stack over IPv6.

Why interesting: FreeBSD netinet6 has a steady CVE stream (nd6, icmp6,
mld6, rtsock). Socket-layer syscalls are reachable from our foothold
(create_socket handles the FW>=8.00 socket restriction through the JIT path).

Probes:
- setsockopt/getsockopt with IPPROTO_IPV6 option numbers in the 1-100 range
  and crafted option buffers (the pktopts layout).
- sendmsg with crafted cmsghdr chains (SCM_RIGHTS paths, IPv6 pktinfo,
  extension-header cmsg).
- A malicious-IPv6-address network setup (Phase 5) to feed crafted packets
  into the stack from a second box — requires PC-side raw socket generator.

## 5. SysV IPC (semsys / msgsys / shmsys)

History: semop/semctl races, msgrcv size bugs — PS4 classics.

Probes: exercise IPC_CREAT/EXCL with odd perms, msgrcv with huge msgsz,
semop with negative ops. POSIX mq (kmq_*) ditto.

## 6. Sony-custom syscalls (least-reviewed code)

- jitshm_create / jitshm_alias (0x215/0x216) — JIT shared memory; custom
  vm_object handling. Aliasing bugs = page-table tricks = powerful.
- randomized_path (0x25a) — returns a random path; string handling to audit.
- is_in_sandbox (0x249) — trivial but check its privilege check logic.
- dynlib_load_prx / dynlib_unload_prx (0x252/0x253) — module loader from
  usermode: name mangling, path validation, double-unload refcounts.
- dlsym (0x24f) — address validation of symbol targets.

## 7. mmap / munmap / vm_map flags

- MAP_FIXED alias/overlap checks, MAP_ALIGNED, MAP_GUARD, MAP_STACK,
  MAP_NO_COALESCE, the PS5-specific MAP_* bit meanings.
- munmap partial-page edge cases, mprotect on guard gaps.
- The sandbox's mmap filter — find the filter gap.

## 8. Sound + ioctl surface

- FreeBSD sound(4) ioctls (CVE-2019-5607 class: hdaa/mixer channel counts).
- Which /dev nodes does the ps2emu sandbox allow? Probe sceKernelOpen on
  /dev/audio0, /dev/dsp*, /dev/sndstat, /dev/null, /dev/zero, /dev/urandom.
- Any device that opens is a new attack surface (ioctl fuzzing).

## 9. Newer FreeBSD imports

sigfastblock, close_range, fspacectl, copy_file_range, procctl, getrandom,
shm_open2, shm_rename — newer upstream code Sony imported. New code = less
reviewed. Probe each for PS5 presence (Phase 2 answers this) then argscan.

## 10. The patches we CAN see (public knowledge)

- 14.20: aio_multi_delete generation-ID check (confirmed by notnotzecoxao's
  diff screenshot) — tells us exactly which pattern Sony fixes and how.
- 14.00: patched Gezine's 13.xx kernel bug (kqueueex-era? unknown class).
- 14.10: closed the older hypervisor bug (per scene analysis).
- 14.22/14.23: unknown security fixes. Behavioral differential testing
  between 14.20 and 14.23 (if you have a second console on 14.20/14.10) is
  the closest thing to a diff we have — syscall behavior deltas = patch
  hints. Worth acquiring a second console on 14.10/14.20 for this alone.

## 0. Confirmed syscall map (garlicsaves.com PS5 table, integrated into lc.py)

Full 723-entry table now lives in `pc/syscalls_ps5.json`. Verified on-console
behavior so far (14.23): 0x00 `sys_syscall(0,…)` = recursive dispatch panic;
0x08 `sys_compat.creat(NULL,0)` = panic. The whole `sys_compat.*` /
`sys_obs_*` / `sys_obsolete*` thunk family is deferred to targeted argscan.

High-value confirmed targets (numbers from the table):

| Num | Name | Why |
|-----|------|-----|
| 0x296 | sys_aio_multi_delete | **The Prolapse target.** 14.20 added the gen-ID check here — the surrounding family may not have it |
| 0x295/0x29C/0x29D/0x29E | aio_submit / aio_create / aio_submit_cmd / aio_init | Sony's custom AIO layer — less review than upstream |
| 0x297/0x298/0x29A | aio_multi_wait / poll / cancel | same family, same lock patterns |
| 0x23D / 0x259 | sys_mdbg_call / sys_mdbg_service | debug syscalls present in retail kernel |
| 0x26B | sys_test_debug_rwmem | literally "test debug rwmem" — kernel mem r/w candidate |
| 0x224 / 0x28D-0x291 / 0x2A1 | batch_map / blockpool_* | custom memory management, batch ops = race surface |
| 0x274 / 0x275 / 0x276 | mmap_dmem / physhm_open / physhm_unlink | direct memory / physical shm |
| 0x2A3 | reserve_2mb_page | hugepage allocator |
| 0x24B / 0x25F | get_authinfo / get_self_auth_info | auth info disclosure? |
| 0x25E / 0x283 / 0x269 / 0x26F | is_development_mode / set_chicken_switches / set_gpo / get_gpo | global flags — privilege-sensitive setters |
| 0x223 | query_memory_protection | XOM/page-protection query — RE helper |
| 0x231/0x232/0x28B/0x28C/0x2AE | suspend/resume/terminate process | process-control surface |
| 0x2C6-0x2C8 | app_save / app_restore / saved_app_delete | filesystem-side app state mgmt |
| 0x2CB / 0x2CC | ioreq / openintr | I/O + interrupt registration |
| 0x2D2 | workspace_ctrl | newest custom syscall |

## Methodology per target

1. Locate the FreeBSD 11/12 function (sys/kern/sys_generic.c, kern_umtx.c,
   kern_event.c, kern_sysv_*.c, netinet6/*, vfs_aio.c...).
2. List its CVE/fix history; read the fix commits — fixes name the bug class.
3. Write a Lua probe implementing the abuse hypothesis (base: argscan
   template; extended: custom lua/ files under lab/lua/probes/).
4. Run under the orchestrator; every non-standard result (not-EINVAL/EFAULT,
   hang, panic, process death) is a triage lead.
5. Reproduce 10x, minimize the trigger, document in lab/docs/findings/.

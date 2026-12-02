# PS5 14.23 Jailbreak — Research Plan

Goal: go from a public usermode foothold (Luac0re via Star Wars Racer Revenge)
to kernel read/write on firmware 14.23, and from there to a working HEN
(data-only kernel patches) — a full jailbreak without needing a hypervisor
escape, which is the only realistic end state for a solo researcher on 14.2x
(hypersisor escape is a separate, much harder project; no public path exists).

Hard truth up front: 14.23 is Sony's latest kernel with every publicly-known
bug patched. Success requires finding a *new* kernel bug. That is a
discovery process. This plan maximizes the odds and builds every tool needed.

## Phase 0 — Foothold (0.5–1 day)

- [ ] Buy Star Wars Racer Revenge (digital, PSN) — US CUSA03474 or EU CUSA03492
- [ ] Launch the game once, make a save, close it
- [ ] Download Luac0re release (Gezine/Luac0re, v2.4b+)
- [ ] Resign the included savedata for your account:
      - free web resigner (r/PS5_Jailbreak "Luacore Save Resigner": account ID in,
        resigned save out) — OR jailbroken PS4 + Apollo Save Tool
- [ ] USB import the save (Settings > Saved Data (PS4) > USB Drive > Copy)
- [ ] Launch game > OPTIONS > HALL OF FAME
- [ ] Confirm dialog: "Remote Lua Loader ... Listening: <ip>:9026"
- [ ] `python lab/pc/lc.py env <ps5-ip>` → fingerprint appears on UDP 8080

Failure mode: if jit_init() fails on 14.23 (the loader requires the JIT
exploit to enable networking on FW >= 8.00), the dialog reports it. Fallback:
Artemis-engine Lua game route (Raspberry Cube / Hamidashi Creative + remote
lua loader) — same probe suite works there with minor API differences.

## Phase 1 — Fingerprint (done by `env`)

Confirm: platform, FW_VERSION, TITLE_ID, EBOOT/LIBC/FIOS/LIBKERNEL bases,
syscall trampoline address, uid, sandbox status. All recorded to
`pc/state/results.jsonl`.

## Phase 2 — Syscall crash oracle (0.5–2 days, mostly machine time)

`python lab/pc/lc.py enum <ps5-ip> --start 0 --end 0x260`

- Calls every syscall 0x00–0x260 with six zero args, one at a time.
- Result classes: ok (+errno), lua_error, timeout/hang/kernel-panic.
- Panics reboot the console; `resume` continues from the crash index.
- Output: every syscall's behavior under zero-arg invocation, labeled with
  its FreeBSD name where known.

What this tells us:
1. Which syscalls reach interesting kernel paths instead of early EFAULT/EINVAL.
2. Which ones the sandbox blocks, and how (errno signature).
3. Which ones hang or panic — crash candidates worth real triage.
4. Where PS5's custom syscalls sit (jitshm, randomized_path, is_in_sandbox...).

## Phase 3 — Argument-class scan (2–5 days)

`python lab/pc/lc.py argscan <ps5-ip> <num>` for every syscall flagged in
Phase 2 (plus the classic families below). The template probes each syscall
with pointer-sized, small, large, and -1 values in each arg slot, one vector
at a time, logging ret/errno per vector. We are hunting for:

- unexpected success (sandbox bypass), 
- kernel-side faults that kill the process instead of returning,
- length/size validation gaps (copyin/copyout patterns),
- any ret/errno pair that contradicts FreeBSD source behavior.

## Phase 4 — Targeted bug hunting (the real work; 2 weeks–3 months, unbounded)

Attack surface in priority order (see ATTACK_SURFACE.md for detail):

1. **AIO** — aio_multi_delete TOCTOU was patched in 14.20. Audit the *other*
   aio paths (aio_read/aio_write/lio_listio/aio_waitcomplete/aio_return,
   and the lio modes) for the same lock-drop/free pattern class.
2. **kqueue/kqueueex** — the ucred cr_ref UAF (patched 13.00) proved this
   subsystem is bug-rich. FreeBSD kqueue has a long CVE history (use-after-
   free in knote lists, EVFILT races). Syscalls: kqueue, kevent, kqueueex.
3. **umtx** — umtx_op sub-op sprawl; PS4's history (UMTX, UMTX2) shows this
   subsystem gives reliable primitives. Look at PSHARED vs private umtx,
   robust lists, PI mutex paths, and 32-bit compat paths.
4. **netinet6** — the old IPV6_2292PKTOPTIONS UAF (<=4.51) is long patched,
   but IPv6 ancillary data handling (pktopts, icmp6, nd6, mld6) remains a
   classic FreeBSD minefield. Reachable via socket syscalls we can call.
5. **sysv IPC** — semsys/msgsys/shmsys (semop/semctl UAF class, msgrcv
   races). PS4-classic, PS5 lightly explored publicly.
6. **mmap/vm_map** — custom MAP_ flags, jitshm_create/jitshm_alias (Sony
   custom, written by humans, less reviewed), MAP_FIXED alias tricks,
   munmap races.
7. **sound(4) + ioctls** — FreeBSD audio ioctls have a recent CVE history
   (CVE-2019-5607 class). The process can open /dev/audio? via sceKernelOpen
   — test which device nodes are reachable from the sandbox.
8. **threading** — thr_new/thr_create, rtprio_thread, thr_kill2, sigfastblock
   (newer FreeBSD feature — new code = new bugs).
9. **procctl/close_range/fspacectl/copy_file_range** — newer FreeBSD syscalls
   Sony may have imported wholesale.

Method (for each target):
- Read the matching FreeBSD 11/12 kernel source (public) and its CVE history.
- Build a behavioral model (what should happen) from the source.
- Write Lua probes (via the loader) that exercise the path with crafted
  args; use the argscan harness as the base.
- Anything that panics/hangs/corrupts = candidate. Reproduce. Minimize.
- LLM-assisted audit: feed the FreeBSD function + Sony's known patch diffs
  (public for <=13.60, behavioral for 14.2x) to an LLM to spot the
  lock/refcount/length mistake. This is how the 2026 hypervisor bug was found.

Limitation to respect: we cannot statically diff the 14.23 kernel (no public
decrypted kernel dump; kernel is XOM + encrypted on disk). Until we have
kernel r/w, everything is behavioral (probe) + upstream-source guided.

## Phase 5 — Primitive build (2 weeks–2 months after a bug is found)

For the winning bug:
- KASLR defeat without any leak: fault-code oracle (ZigZagBoi1/PS5-14.10-
  Research documents a base-per-boot oracle on 14.10; replicate on 14.23).
  Kernel slide is small and coarse — oracle or crash-timing recovery works.
- Heap/zone grooming via repeated syscalls; UAF reallocation with attacker-
  controlled objects (POSIX shm pages, jitshm, msghdr spray).
- Build write-what-where → full kread/kwrite → patch `ucred`/process creds
  → root, drop sandbox flags.

## Phase 6 — HEN (1–4 weeks after kernel r/w)

Data-only patches, no hypervisor:
- Root + sandbox exit first.
- Debug Settings menu enablement (the visible "it's jailbroken" milestone —
  what Gezine showed on 14.10).
- etaHEN-style: ftp server, payload ELF loading (elfldr already exists for
  the userland side), trophy bypass, fps/trainer patches.
- Game dumping (SaudiDos claims kernel-only dump on 14.2x is possible — the
  dump path is SCE syscalls + I/O, not HV).
- FPKG install will NOT work without A53/HV. Accept: HEN + dumps + homebrew
  ELFs is the deliverable. That is the definition of a 14.23 jailbreak.

## Time and odds (honest)

- Phases 0–3: days. All tooling shipped in this repo.
- Phase 4: the variable. A motivated solo + LLM-assisted auditing has a real
  but unknowable chance (the same approach found the Sept 2026 hypervisor bug).
  Weeks to months; possibly nothing.
- If the private 14.23 chain (Jordy Jan-1 rumor) drops publicly first: pivot
  to payload development on top of it — your lab, probes, and HEN plans
  transfer directly.

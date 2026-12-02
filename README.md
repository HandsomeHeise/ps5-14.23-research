# PS5 14.23 Jailbreak Research

Research notes and tooling for PlayStation 5 system software **14.23**
(26.07-14.23.00) — the firmware that, as of this writing, has no public
jailbreak.

The work starts from the only public usermode foothold available on 14.23
(Luac0re via *Star Wars Racer Revenge*), builds a native payload runner on top
of it, maps the kernel syscall surface from inside the sandbox, and looks for a
new kernel bug — because every publicly known kernel and hypervisor bug is
patched on this firmware.

Everything here was produced on a retail console, uid 1, `is_in_sandbox = 1`,
`is_development_mode = 0`, with no devkit and no kernel exploit.

## Status at a glance

| Item | State |
|---|---|
| Firmware | 14.23 (latest at time of writing) |
| Public jailbreak | ✗ — public chains end at 13.60 (Relapse) |
| Usermode code exec on 14.23 | ✓ via Luac0re 2.4b (PS2 emulator escape) |
| Native payload execution in both emulator processes | ✓ |
| Syscall table classified (723 slots) | ✓ |
| Kernel access | ✗ — requires a new bug; this is the open problem |
| Hypervisor escape on 14.2x | ✗ — nothing public exists |

## Repository layout

```
ps5-14.23-jailbreak-research.md   Scene/firmware overview, exploit landscape, plan
lab/
  README.md                       Foothold install (game + save resign) and usage
  docs/
    PLAN.md                       Phase plan: foothold → kernel r/w → HEN
    ATTACK_SURFACE.md             Prioritized bug-hunt targets
    14.23-toolkit.md              The userland toolkit built on Luac0re
    findings.md                   Syscall triage log (kernel kills)
    dos-report.md                 Writeup of the unvalidated-syscall-argument DoS
    h1-submission.md              HackerOne draft for that finding
    luac0re-api.md                Luac0re Lua API reference
    SESSION_STATUS.md             Lab session log / resume notes (German)
    relapse_*.js                  Reference material from the public 13.60 chain
  pc/
    lc.py                         Main client: env / enum / resume / argscan / send
    log_server.py                 UDP log capture (port 8080)
    syscalls_ps5.json             PS5 syscall table (garlicsaves.com dump)
    syscalls_ps5.html             Same table, HTML source
    state/                        Raw probe captures and run state
  lua/probes/                     Lua probe templates (syscalls, races, JIT, memory)
  luac0re_src/                    Savedata-side loader source extracted from the console
  save/                           Resigned CUSA03474 / CUSA03492 savedata
  Luac0re_2.4b.zip                Upstream Luac0re release (Gezine/Luac0re)
```

## What was found

- **Complete classification of the 14.23 syscall table** (723 slots) through a
  crash-oracle scanner running inside the sandboxed `ps2emu` process.
- **50 syscall numbers kill the process or panic the kernel** when called with
  attacker-controlled arguments. Classes: NULL-path wrappers, missing sandbox
  policy hooks (`ptrace`, `ktrace`, `setuid`-family, Capsicum), SysV IPC,
  AIO, NFS, plus a set of anomaly slots whose behaviour doesn't match their
  table names.
- **A native code execution recipe** on top of Luac0re that survives the
  two-process split between the emulator's main eboot and the
  `ps2-emu-compiler` process (see `lab/docs/14.23-toolkit.md`).
- The DoS is robustness/availability only — no memory corruption, no write
  primitive, no privilege escalation was demonstrated.

The trigger list and per-syscall argument shapes live in
`lab/docs/findings.md` and `lab/docs/dos-report.md`.

## Quick start

Requires a PS5 on 14.23, *Star Wars Racer Revenge* (CUSA03474 / CUSA03492), a
USB stick, and Python 3 on a PC on the same LAN.

```powershell
# 1. install the foothold — see lab/README.md
# 2. after the loader dialog appears on the console:
cd lab/pc
python lc.py netcheck 192.168.1.50
python lc.py env     192.168.1.50
python lc.py enum    192.168.1.50 --start 0 --end 0x260
python lc.py send    192.168.1.50 ..\lua\probes\kevent_smoke.lua.tpl
```

## Warning

- Syscall probing **can kernel-panic the console**. It recovers by rebooting;
  the probes never write to flash. Still, do not run this on a console you
  cannot afford to power-cycle.
- **Do not update past 14.23.** If a 14.2x chain drops, this is the firmware
  to be on.
- This is research tooling against your own hardware. Nothing here grants you
  a jailbreak, and the private 14.23 chain described in the notes is not
  included.

## Credits and prior art

Luac0re by Gezine; Lapse/Relapse and the AIO kernel-exploit lineage; the
psdevwiki/ps5-wiki hypervisor documentation; TheFloW, SpecterDev and
fail0verflow for the hypervisor work this builds context from. Links per topic
are in `ps5-14.23-jailbreak-research.md`, section 7.

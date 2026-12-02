# PS5 14.23 Research Lab

Foothold: Luac0re (Gezine/Luac0re) via **Star Wars Racer Revenge** — usermode
native code execution on latest firmware. Goal: find a new kernel bug on
14.23 and build a jailbreak from it (see docs/PLAN.md).

```
lab/
  pc/                  PC-side tooling (Python 3, stdlib only)
    lc.py              main client: send / env / enum / resume / argscan
    log_server.py      UDP log capture (port 8080)
  docs/
    PLAN.md            phases + milestones
    ATTACK_SURFACE.md  where the bugs are
```

## 0. What you need

- PS5 on 14.23 (yours)
- Star Wars Racer Revenge — **digital from PSN is fine** (US CUSA03474 or
  EU CUSA03492; it's a PS4 title, playable on PS5)
- Luac0re release ZIP: https://github.com/Gezine/Luac0re/releases
- PC on the same LAN as the PS5, with Python 3
- A USB stick
- (Optional) a jailbroken PS4 — only needed for the Apollo resign route

## 1. Install the foothold

1. On the PS5: **turn off auto-updates** now (Settings > System > System
   Software > System Software Update and Settings). Never take a firmware
   newer than 14.23.
2. Buy + download the game. Launch it once, make a save (needs the game to
   create its save slot), close it.
3. Download the Luac0re release ZIP and extract it.
4. **Resign the included savedata for your PSN account.** Two routes:
   - **Free web resigner** (recommended): the "Luacore Star Wars Racer
     Revenge Save Resigner" (r/PS5_Jailbreak). Enter your PSN account ID
     (16 hex chars — see below), download the resigned save, copy it to the
     USB stick at `PS4\SAVEDATA\<ACCOUNT_ID>\CUSA03474\`.
   - **Jailbroken PS4 + Apollo Save Tool**: export the game save to the
     jailbroken PS4, decrypt, replace the files with the release's
     `savedata` contents, re-encrypt, import back.
   - Your **account ID**: export any PS4 save from your PS5 to USB
     (`Settings > Saved Data (PS4) > Console Storage > Copy to USB`), then
     look at the folder name under `PS4\SAVEDATA\` on the USB — that 16-hex
     folder name is your account ID.
5. Import on PS5: `Settings > Saved Data (PS4) > USB Drive > Copy to
   Console Storage` → select the game → confirm overwrite.
6. Launch the game → `OPTIONS` → `HALL OF FAME`.
7. A dialog appears: "Remote Lua Loader ... Listening: <ip>:9026". You now
   have a usermode research foothold on 14.23.

Troubleshooting:
- No dialog / "JIT exploit failed" → the JIT path is unhappy on your
  firmware. Options: re-check the resigning (a bad resign shows as "Bad save
  resign?"), try the other region's save, or fall back to the Artemis Lua
  route (Raspberry Cube / Hamidashi Creative + shahrilnet/remote_lua_loader).
- The game boots normally → the save wasn't imported (region mismatch?).

## 2. First contact

```powershell
# in lab/pc, with the PS5 IP shown on its dialog:
python lc.py env 192.168.1.50
```

Expected: fingerprint JSON lines arrive over UDP (port 8080). If the loader
is busy it retries; if nothing comes, check Windows Firewall allows inbound
UDP 8080 and outbound TCP 9026.

## 3. Run the syscall crash oracle

```powershell
python lc.py enum 192.168.1.50 --start 0 --end 0x260
```

- Calls every syscall 0x00–0x260 with six zero args, one at a time.
- Results stream to `pc/state/results.jsonl` and the console screen.
- A syscall that hangs or panics the kernel = **no response**; the run stops,
  records it, and tells you to reboot + relaunch the game, then:

```powershell
python lc.py resume 192.168.1.50
```

- Expect a few reboots across the full range. That is data, not failure:
  every panic is a lead for Phase 4 triage (see docs/ATTACK_SURFACE.md).

## 4. Argument-class scan (per interesting syscall)

```powershell
python lc.py argscan 192.168.1.50 0x71    # e.g. socketex
```

Walks 9 arg vectors per syscall (null, page pointer, size pairs, -1, small
values) and logs ret/errno per vector.

## 5. Custom probes

The loader runs any Lua you send it. Template pattern: build your probe on
the API in Luac0re's `lua/` (read64/write64/malloc/syscall.*/create_socket/
send_notification...), use the NETLOG header from `pc/lc.py` so results come
back over UDP, then:

```powershell
python lc.py send 192.168.1.50 myprobe.lua
```

## Safety notes

- Syscall probing CAN kernel-panic the console. It recovers by rebooting
  (hold power). No known brick risk from usermode syscall probing; you are
  never writing to flash, only making syscalls.
- Every run is logged; nothing is sent to Sony (block updates and stay off
  PSN if you want zero risk of an update sneaking in).
- Do not update the console past 14.23, ever, while this project is live.

## Where results live

- `pc/state/results.jsonl` — one JSON line per probe result (searchable).
- `pc/state/enum_state.json` — enumeration progress (safe to delete to restart).
- Console side: `/av_contents/content_tmp/lua_log.txt` on the PS5 holds the
  loader's own error log.

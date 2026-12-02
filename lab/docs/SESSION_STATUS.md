# Session-Status — 2026-12-01

## Stand

- **Pass 1 (Zero-Arg-Scan) ABGESCHLOSSEN:** alle 723 Slots klassifiziert.
  - Ausgeführt/getestet: ~475 Slots.
  - SKIPPED: explizit unsicher, blockierend, obsolete/compat-Thunks,
    deferierte NULL-path-/MAC-/IPC-/AIO-/Capsicum-Klassen und die **komplette
    Sony-Custom-Zone 0x214–0x2D2** (wird mit gültigen Argumenten geprobt,
    nicht mit Nullen).
- **47 bestätigte Kernel-Kills** aus der Sandbox (Details in `findings.md`).
- **Report-Skelett:** `dos-report.md` (wird am Ende gefüllt).
- **Kill-Klassen:** NULL-path, NULL-ptr, Tracing (ptrace/ktrace/utrace),
  Anomalie/Repurposed-Slots, SysV IPC, AIO (aio_read), NFS, kld, MAC,
  cred (setgid/setresuid/getresuid/__setugid), fs-Multiplexoren (nnpfs/afs3),
  fd-0 (fchown), mq (kmq_setattr), **Capsicum (cap_enter, cap_getmode,
  pdfork)**, cpuset, gssd.
- **Validiertes Labor:** kqueue-Zustandsmaschine komplett (socketpair →
  kqueue → kevent ADD → Event → poll → close), `_umtx_op` dispatcht Op-Codes
  (ENOTSUP bei Op 0), `thr_new` funktioniert mit validen Params.
- **Offene Türen:** kqueue/kqueueex, umtx_op, AIO, thr_new → Phase 3.
- **Geschlossen:** NULL-Page-mmap (VM_MIN_ADDRESS 0x10000, EINVAL darunter).
- **KORREKTUR (2026-12-01): zwei Prozesse!** Die Payload läuft im
  **ps2-emu-compiler**-Prozess, aber `func_wrap`/`read64`/`write64`/`malloc`
  (Masticore-ROP) führen im **Haupt-Eboot-Prozess** aus; `jit_*`-Helfer
  führen im Compiler-Prozess aus. Deshalb sind die `0x900A…`-Seiten im
  Compiler zwar les-/schreibbar (prot 5 gemeldet), aber **nicht ausführbar**
  — Exec dort killt den Prozess (verifiziert: `exec3`, `exec8`).
  `jit_write64` auf einen Masticore-`malloc`-Puffer killt ebenfalls, weil
  die Adresse im Compiler-Prozess nicht gemappt ist (verifiziert: `exec6`).
  Executable Code muss als **RX-View im Haupt-Prozess** gemappt werden —
  offizielles Rezept siehe `payloads/shellcode_test.lua` (Repo
  Gezine/Luac0re 2.4b): jitshm_create im Compiler → RW-Alias im Compiler
  mappen und dort Code schreiben → RX-Alias per `jit_send_recv_fd` an
  `NEW_MAIN_SOCK` schicken → im Haupt-Prozess mit
  `sceKernelJitMapSharedMemory(fd,5,&addr)` (Masticore-Wrapper) mappen →
  `func_wrap(rx_addr)()` ausführen.
- Die 32-MB-R+X-Seite `0x900A1C000–0x902A1C000` ist der (NX-)Code-Puffer des
  Compilers, nicht nutzbarer Shellcode-Speicher. `SHELLCODE_BASE` aus
  `jit_init` ist auf dieser FW **falsch** (liegt außerhalb des 256-KB-Fensters
  `0x9009D8000–0x900A18000`, dessen Rest filler ist).
- **Prot-Bitlayout korrigiert:** 0x1 R, 0x2 W, 0x4 X, 0x10 GPU-R, 0x20 GPU-W.
  0x33 ist also CPU-RW + GPU-RW, *nicht* RWX. (Alte Notiz war falsch.)
- **Lua-Umgebung ist ein komplettes Toolkit:** `func_wrap`, `jit_*`,
  `write_shellcode`, `sceKernelJitCreateSharedMemory/Map/…Alias`,
  `scePthreadCreate/Join/Self` (Adressen in `EBOOT_OFFSETS`),
  `thr_new`, ROP-Gadgets, `file_read`/`file_write`.
- **Loader-Quelle liegt auf der Konsole:** `/savedata0/lua/init.lua`
  (aus der Fehlermeldung von `jit_init`). `readsrc` liest sie per
  `file_read` in Hex-Chunks über UDP aus — höchste Priorität, weil damit
  alle Signaturen (JIT, Threads, write_shellcode) bekannt werden.
- **Falle:** `pairs(ADDROF_TABLE)` killt das Spiel sofort (Metamethoden/
  Native-State). Nie Umgebungs-Tabellen iterieren außer den als plain
  bekannten (LIBC_OFFSETS, EBOOT_OFFSETS; DLSYM_OFFSETS ist leer).
- **Falle:** `jit_init` in einem Probe-Payload -> Fehler „init.lua:26"
  und der Loader stirbt kurz danach. Erst Quelle lesen, dann benutzen.

## Wiederaufnahme (nächstes Mal)

1. PS5 an → Spiel starten → **OPTIONS → HALL OF FAME** → Loader-Dialog.
2. `python lab/pc/lc.py netcheck 10.10.10.145` (erwartet: CONNECTED)
3. „ready" → Probes laufen weiter (siehe unten).

## Als Nächstes (Stand 2026-12-01, Abend)

**Erreicht heute:** nativer Code + Threads in beiden Prozessen, Race-Harness,
PS5-Syscall-Whitelist geknackt (Stub-Calling), dlsym auf alle geladenen
Module (VideoOut/Gnm/AudioOut/Pad/Sysmodule), Direct-Memory-Alias des eigenen
Pools (~1,28 GB, kein Kernel), AIO/evf/osem/mdbg/thr-Familien vermessen.

**Offen, nach Wert sortiert:**

1. **Device-Stack (GPU/Audio/Video) — der einzige verbleibende große
   Kernel-Angriffsflächenteil.** `sceGnmSubmitCommandBuffers`,
   `sceVideoOutOpen`, `sceAudioOutOpen` sind per dlsym auflösbar. Nächstes:
   Gnm-Kontext-/Command-Buffer-ABI aus dem Eboot ziehen (Eboot-Text ist
   lesbar), dann prüfen, ob Puffer-Adressen validiert werden. Historisch war
   GPU-DMA der PS4-Königsweg.
2. **Eboot-Dump + Analyse.** ELF-Header/Dynamic/Imports aus `EBOOT_BASE`
   lesen (libc/libkernel-Text ist execute-only, Eboot nicht) → Importliste,
   ioctl-Requests, Gnm-Strukturen. capstone ist lokal vorhanden.
3. **`thr_get_ucontext`-ABI** eingrenzen (Worker suspendieren, Größen- und
   Reihenfolgen-Varianten).
4. **`_umtx_op` op-weise**, kqueue/kevent-Races — billig, bisher alles
   gehärtet.
5. **Report/Writeup** fertigstellen: der 14.23-Toolkit-Teil (nativer
   Payload-Runner + Landkarte) ist für sich schon selten.

**Harte Wahrheit:** Ohne neuen Kernel-Bug (plus KASLR-Leak) gibt es auf 14.23
keinen JB. Alle öffentlichen Ketten enden bei 13.60; die AIO-/Routing-Leaks
sind seit ~14.00 zu, `0x2D7` existiert nicht mehr, der Direct-Memory-Alias
führt nur in den eigenen Pool.

## Neue Probes (lab/lua/probes/)

| Probe | Zweck |
|---|---|
| `kevent_smoke` | komplette kqueue-Zustandsmaschine (verifiziert OK) |
| `umtx_enum` | 32 `_umtx_op`-Sub-Ops mit Timeout |
| `mtypeprobe` | `mtypeprotect` Typen 0–7, 3-/4-Arg-Form |
| `sony_introspect` | Sony-Zone-Getter mit validen Puffern |
| `sony_leak` | dynlib-Liste + get_authinfo-Dump |
| `modinfo`, `modinfo2`, `modinfo3` | ABI-Suche für `dynlib_get_info` |
| `mem_probe` | test_debug_rwmem, query_memory_protection, virtual_query, mdbg_* |
| `memmap_walk` | Userland-Mapping-Orakel via `query_memory_protection` |
| `evf_probe`, `evf2`, `evf3` | Event-Flag-Zyklus + trywait-Modus-Matrix |
| `call1` | Einzel-Syscall-Probe mit `pre`-Log, `--num`/`--mode` |

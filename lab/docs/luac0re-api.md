# Luac0re 2.4b — recovered loader source (FW 14.23)

The loader scripts live on the console at `/savedata0/lua/` and were extracted
over UDP with `file_read` (see `lab/lua/probes/readsrc*.lua.tpl`). Local copies:

- `lab/luac0re_src/init.lua`, `main.lua`, `global.lua`, `memory.lua`,
  `func.lua`, `misc.lua`, `syscall.lua`, `rop.lua`, `remotelualoader.lua`
- `lab/luac0re_src/jit/jit__jit.lua` (the JIT exploit itself) and `jit2/`
  (`jit_rop`, `jit_func`, `jit_memory`, `jit_syscall`, `jit_misc`)

Module load order (main.lua): global, rop, memory, func, misc, syscall,
remotelualoader, jit. `jit_init()` is called at boot; on failure the dialog
"JIT exploit failed" is shown and the loader exits.

## Two ROP engines

1. **masticore path** (globals `func_wrap`, `read64`, `write64`, `malloc`,
   `call_rop`): uses EBOOT gadgets (`EBOOT_BASE + 0x...`) and
   `LUA_PIVOT_SCRATCH = EBOOT_BASE + 0x5C00000`. This is what every
   `syscall.*` call in the loader uses.
2. **JIT path** (`jit_func_wrap`, `jit_read64`, `jit_write64`,
   `jit_syscall.*`): uses gadgets inside the emulator's JIT code cache
   (`JIT_BASE + 0x...`) and `FAKE_RSP = OOB_SCRATCH_BASE + 0x60000`.
   `create_socket(AF_INET,...)` on PS5 >= 8.00 routes through this path, so it
   is exercised by every probe we run.

## Key globals after a successful boot

| name | value (this boot) | meaning |
|---|---|---|
| BRIDGE_BASE | 0x900000000 | RW view of the bridge (0x9D4000) |
| SCRATCH_BASE | 0x900030000 | bridge scratch |
| DOOR3_SHM / DOOR4_SHM | 0x9009C83F0 / 0x9009CBDA0 | doorbell SHM structs |
| OOB_ARRAY_POINTER | 0x903A5C730 | OOB array base (changes per boot) |
| OOB_SCRATCH_BASE | 0x900032000 | ROP scratch, result slot at +0x2000 |
| JIT_STRING_SCRATCH | 0x900062000 | string args for ROP calls |
| EE_PROG_BASE | 0x900A14000 | EE recompiler code buffer |
| SHELLCODE_BASE | 0x900A24000 | "safe shellcode address", RX |
| SHELLCODE_SCRATCH | 0x9000C0000 | RW staging buffer (write_shellcode uses it) |
| IPU/EE/IOP/VU0/VU1_PROG_* | 0x9009D4000... | per-unit code buffers |
| NEW_MAIN_SOCK / NEW_JIT_SOCK | 0x23 / 0x6 | fd bridge sockets |
| JIT_BASE | 0x38944000 (varies) | emulator JIT base (not mapped in this process) |

Mappings measured with `query_memory_protection`:
- 0x9009D8000-0x900A18000 (256 KB) prot 5 = R+X  (live JIT code)
- 0x900A18000-0x900A1C000 hole (EACCES)
- 0x900A1C000-0x902A1C000 (32 MB) prot 5 = R+X (EE/IOP/VU code buffers)
- 0x900000000-0x9009D4000 (10 MB) prot 3 = RW

## write_shellcode / execution

```lua
function write_shellcode(dest, hexstr)
    local sc = hex_to_binary(hexstr)
    write_buffer(SHELLCODE_SCRATCH, sc)      -- RW staging
    jit_memcpy(dest, SHELLCODE_SCRATCH, #sc) -- copy into the JIT buffer
end
```

`write_shellcode(SHELLCODE_BASE, "...")` **does write**: readback at
0x900A24000 returns the injected bytes (the rest keeps the 0xB0F0 filler).
So the RX page is writable in practice.

**Open problem (2026-12-01):** calling that code via `jit_func_wrap(SHELLCODE_BASE)()`
kills the process at the call (`pre_call_jit` is the last log line). Next test
(`exec3`) distinguishes "page is not CPU-executable" from "chain/return
problem" by calling a bare `0xC3` (ret) at the same address, after validating
the chain with `jit_func_wrap(jit_getpid_addr)`.

## Threads

`scePthreadCreate` is `EBOOT_OFFSETS.scePthreadCreate` (EBOOT_BASE+0x389660),
`scePthreadJoin` +0x3895E0, `scePthreadSelf` +0x3895C8. `main.lua` itself uses
`scePthreadCancel(read64(THREAD_HANDLE_*))` on the IOP/SPU2 and GS threads, so
the API is live in this process. Thread entry functions must be executable
code pointers - same open problem as above.

## Lessons

- `jit_init()` must never be called again: it cancels the runtime-bridge
  thread (`scePthreadCancel(read64(THREAD_HANDLE_RUNTIME_BRIDGE))`) and the
  loader dies shortly after. It is boot-only.
- Never iterate `ADDROF_TABLE` / `WRITE_TABLE`: `addrof()` uses
  `ADDROF_TABLE[1] = obj` and `WRITE_TABLE[2] = addr - 0x20` as live native
  state; iterating it crashes the game.
- `read64/write64` are ROP calls into the host process - they work on host
  addresses (heap 0x200..., libkernel, EBOOT, bridge), not on PS2 guest
  memory.

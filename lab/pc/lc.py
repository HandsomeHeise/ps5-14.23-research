#!/usr/bin/env python3
"""
lc.py - PS5 14.23 research client (Luac0re / Star Wars Racer Revenge foothold).

Talks to the Remote Lua Loader on the console (TCP 9026) and to the UDP log
channel (port 8080) that probe payloads report their results on.

Commands:
    lc.py send <host> <file.lua>               send a raw payload
    lc.py env <host>                           fingerprint the console
    lc.py enum <host> [--start 0] [--end 0x260]  syscall crash-oracle scan
    lc.py resume <host>                        continue enum after a reboot
    lc.py argscan <host> <num>                 argument-class scan of one syscall

Every probe payload logs exactly one JSON line over UDP; the orchestrator
pairs each TCP send with its UDP result. A payload that produces no result
within the timeout is treated as a console hang or kernel panic, recorded,
and the run stops so you can reboot the console and `resume`.

stdlib only. Windows/Linux/macOS. No dependencies.
"""
import argparse
import json
import os
import re
import socket
import string
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.path.join(HERE, "state")
RESULTS_FILE = os.path.join(STATE_DIR, "results.jsonl")
STATE_FILE = os.path.join(STATE_DIR, "enum_state.json")

UDP_LOG_PORT = 8080
TCP_LOADER_PORT = 9026

# --------------------------------------------------------------------------
# PS5 syscall table loaded from syscalls_ps5.json (garlicsaves.com dump,
# 723 entries, FreeBSD-9-derived numbering incl. Sony custom syscalls).
# --------------------------------------------------------------------------
def _load_syscall_table():
    path = os.path.join(HERE, "syscalls_ps5.json")
    with open(path, encoding="utf-8") as f:
        rows = json.load(f)
    return {r["num"]: r["name"] for r in rows}


SYSCALL_NAMES = _load_syscall_table()



def syscall_name(num: int) -> str:
    return SYSCALL_NAMES.get(num, "?")


# Explicitly unsafe with six zero args:
#  0x0   sys_syscall dispatcher: code=0 -> recursive dispatch -> kernel panic (verified)
#  0x1   sys_exit(0) -> terminates the loader process (game "crashes")
#  0x2   sys_fork()  -> forked child inherits the accept loop -> duplicate loaders
#  0x8   sys_compat.creat(NULL,0) -> kernel panic (verified on 14.23)
#  0x37  sys_reboot(0) -> RB_AUTOBOOT; would reboot the console mid-scan
#  0x42  sys_vfork()  -> parent blocks until child execs/exits -> loader hangs
#  0x1af sys_thr_exit(NULL) -> kills the loader's thread
SKIP_SYSCALLS = {0x0, 0x1, 0x2, 0x8, 0x37, 0x42, 0x1AF, 0xC6, 0xFB}  # 0xC6 = __syscall (2nd dispatcher), 0xFB = rfork (fork-like with flags=0)

# Syscalls that block indefinitely with zero args (expected upstream behavior,
# not bugs - but they hang the loader thread, so skip in pass 1):
# 0x5D select  - timeout ptr NULL -> infinite block (observed)
# 0xD1 poll    - timeout = 0 -> infinite block
# 0xE3 msgrcv  - no message, no NOWAIT -> infinite block
BLOCKING_SYSCALLS = {0x5D, 0xD1, 0xE3, 0x1BA, 0x20A}  # select, poll, msgrcv, thr_suspend(NULL)=indefinite sleep, pselect(NULL ts)

# VFS path-entry syscalls deferred from the zero-arg pass. Confirmed so far:
# 0x08 compat.creat -> kernel panic, 0x09 link -> process kill. The namei()
# family with NULL user pointers is the suspect class; these get probed once
# each, with valid vs NULL pointers, in the dedicated NULL-triage session.
DEFER_NULL_PATH = {
    0x0A,  # unlink
    0x0C,  # chdir
    0x0E,  # mknod
    0x0F,  # chmod
    0x10,  # chown
    0x15,  # mount
    0x16,  # unmount
    0x39,  # symlink
    0x3A,  # readlink
    0x3B,  # execve
    0x3D,  # chroot
    0x55,  # swapon
    0x80,  # rename
    0x84,  # mkfifo
    0x88,  # mkdir
    0x89,  # rmdir
    0x8A,  # utimes
    0xBC,  # stat
    0xBE,  # lstat
    0xBF,  # pathconf
    0xC4,  # getdirentries
    0x112,  # lchmod
    0x114,  # lutimes
    0x1E3,  # shm_unlink
    0x1CE,  # kmq_unlink
    0x1EA,  # fchmodat
    0x1EB,  # fchownat
    0x1ED,  # fstatat
    0x1EE,  # futimesat
    0x1EF,  # linkat
    0x1F0,  # mkdirat
    0x1F1,  # mkfifoat
    0x1F2,  # mknodat
    0x1F3,  # openat
    0x1F5,  # renameat
    0x1F6,  # symlinkat
    0x1F7,  # unlinkat
    0x25A,  # randomized_path
    0x258,  # sandbox_path
    0x276,  # physhm_unlink
    0x2C8,  # saved_app_delete
    0x0FE,  # lchown - killed 2026-12-01, verified NULL-path class
    0x113,  # netbsd_lchown - killed 2026-12-01, NULL-path class
    0x115,  # netbsd_msync - same compat family, panic-risk pattern
    0x187,  # lchflags - path-based chflags variant, NULL-path class risk
    0x18C,  # statfs - path-based, NULL-path class risk
    # kld (kernel linker) family - kldunload killed with zero args:
    0x131,  # kldunload - killed 2026-12-01
    0x133,  # kldnext
    0x134,  # kldstat
    0x135,  # kldfirstmod
    0x151,  # kldsym
    0x1BC,  # kldunloadf
    # cred family kills (setgid 0xB5, setresuid 0x137 verified; setuid/seteuid/
    # setegid are cleanly hooked with EPERM - the gid/resuid paths are not):
    0x138,  # setresgid - sibling of killed setresuid
    0x169,  # getresgid - sibling of killed getresuid
    # MAC (Mandatory Access Control) family - __mac_get_proc killed with
    # NULL label pointer (verified). Whole family deferred:
    0x181,  # __mac_set_proc
    0x182,  # __mac_get_fd
    0x183,  # __mac_get_file
    0x184,  # __mac_set_fd
    0x185,  # __mac_set_file
    0x18A,  # mac_syscall (multiplexor)
    0x199,  # __mac_get_pid
    0x19A,  # __mac_get_link
    0x19B,  # __mac_set_link
    0x19F,  # __mac_execve
    0x130,  # kldload
    0x132,  # kldfind
    0x195,  # ksem_open
    0x196,  # ksem_unlink
    0x1C9,  # kmq_open
    0x1CB,  # kmq_timedreceive - family kill pattern (kmq_setattr verified)
    0x1CC,  # kmq_timedsend
    0x1CD,  # kmq_notify
    # cpuset multiplexor family - cpuset(0,...) killed with op 0:
    0x1E5,  # cpuset_setid
    0x1E6,  # cpuset_getid
    0x275,  # physhm_open
    # AIO family - family-level kill pattern established (aio_read panics with
    # NULL aiocb). Full member set deferred to the AIO argscan session, which
    # probes with VALID aiocb pointers (the real target of phase 3):
    0x100,  # aio_write
    0x13A,  # aio_return
    0x13B,  # aio_suspend
    0x13C,  # aio_cancel
    0x13D,  # aio_error
    0x167,  # aio_waitcomplete
    0x1D1,  # aio_fsync
    0x295,  # aio_submit
    0x296,  # aio_multi_delete  <- Prolapse target
    0x297,  # aio_multi_wait
    0x298,  # aio_multi_poll
    0x29A,  # aio_multi_cancel
    0x29C,  # aio_create
    0x29D,  # aio_submit_cmd
    0x29E,  # aio_init
    0x2B0,  # aio_mlock
    # SysV IPC singles - family-level kill pattern already established
    # (semsys/msgsys/shmsys/semget all panic with zero args):
    0xDE,  # semop
    0xE1,  # msgget
    0xE2,  # msgsnd
    0xE4,  # shmat
    0xE6,  # shmdt
    0xE7,  # shmget
    0x1FE,  # __semctl
    0x1FF,  # msgctl
    0x200,  # shmctl
    # Capsicum family - kill cluster verified (cap_enter 0x204, cap_getmode
    # 0x205 both panic from the sandbox):
    0x2A6,  # cap_rights_limit
    0x2A7,  # cap_ioctls_limit
    0x2A8,  # cap_ioctls_get
    0x2A9,  # cap_fcntls_limit
    0x2AA,  # cap_fcntls_get
    # Capsicum process-descriptor family - pdfork (0x206) verified kill:
    0x207,  # pdkill
    0x208,  # pdgetpid
    # rctl (resource limits) - MAC/LAC-adjacent framework, same unhardened
    # kernel object class as the MAC kills:
    0x20D,  # rctl_get_racct
    0x20E,  # rctl_get_rules
    0x20F,  # rctl_get_limits
    0x210,  # rctl_add_rule
    0x211,  # rctl_remove_rule
}

# The whole Sony custom zone (0x214..0x2D2) is NOT scanned with zero args.
# Zero-arg probing there only produces "multiplexor panics with op 0" noise at
# the cost of one reboot per entry. It is probed with VALID arguments by the
# dedicated phase-3 payloads (sony_introspect, evf/osem/opmc/budget/mdbg
# targeted probes) instead.
SONY_ZONE = (0x214, 0x2D2)


def skip_reason(num: int):
    """Return a reason string if this syscall should be skipped in pass 1."""
    if num in SKIP_SYSCALLS:
        return "explicit skip (unsafe with zero args)"
    if num in BLOCKING_SYSCALLS:
        return "blocks indefinitely with zero args (expected)"
    if num in DEFER_NULL_PATH:
        return "deferred: NULL-path triage (panic-risk class, argscan later)"
    if SONY_ZONE[0] <= num <= SONY_ZONE[1]:
        return "deferred: Sony custom zone (valid-arg probes, not zero-arg)"
    name = syscall_name(num)
    # Deprecated FreeBSD compat/obsolete thunks. sys_compat.creat (0x08)
    # panics on zero args; the rest of the family is likely to behave the
    # same. Deferred to targeted argscan in pass 2.
    for pat in ("sys_compat", "sys_obs_", "sys_obsolete"):
        if name.startswith(pat):
            return "deprecated thunk class (panic-risk pattern, deferred)"
    return None


# --------------------------------------------------------------------------
# Lua payload templates ({{PLACEHOLDER}} substitution)
# --------------------------------------------------------------------------

NETLOG_HEADER = r"""
local PC_IP = "${PC_IP}"
local function htons(p) return ((p << 8) | (p >> 8)) & 0xFFFF end
local function parse_ip_le(ip)
    local a,b,c,d = ip:match("(%d+)%.(%d+)%.(%d+)%.(%d+)")
    return (d<<24) | (c<<16) | (b<<8) | a
end
local log_sock = -1
local log_addr = 0
do
    log_sock = create_socket(AF_INET, SOCK_DGRAM, 0)
    if log_sock and log_sock >= 0 then
        log_addr = malloc(16)
        write8(log_addr + 1, 2)
        write16(log_addr + 2, htons(${LOG_PORT}))
        write32(log_addr + 4, parse_ip_le(PC_IP))
    end
end
local function logline(s)
    print(s)
    if log_sock and log_sock >= 0 and log_addr then
        pcall(syscall.sendto, log_sock, s .. "\n", #s + 1, 0, log_addr, 16)
    end
end
"""

ENV_PROBE_TEMPLATE = NETLOG_HEADER + r"""
local function hx(v) return string.format("0x%X", v & 0xFFFFFFFFFFFFFFFF) end
local function safe(label, fn)
    local ok, res = pcall(fn)
    if ok then logline(string.format('{"probe":"env","key":%q,"value":%q}', label, tostring(res)))
    else logline(string.format('{"probe":"env","key":%q,"error":%q}', label, tostring(res))) end
end
safe("platform", function() return PLATFORM end)
safe("fw_version", function() return FW_VERSION end)
safe("title_id", function() return TITLE_ID end)
safe("user_id", function() return USER_ID end)
safe("eboot_base", function() return hx(EBOOT_BASE) end)
safe("libc_base", function() return hx(LIBC_BASE) end)
safe("fios_base", function() return hx(FIOS_BASE) end)
safe("libkernel_base", function() return hx(LIBKERNEL_BASE) end)
safe("syscall_address", function() return hx(syscall.syscall_address) end)
safe("current_ip", function() return get_current_ip() end)
safe("jailbroken", function() return tostring(is_jailbroken()) end)
safe("uid", function() return syscall.getuid() end)
safe("sandboxed", function() return syscall.is_in_sandbox() end)
safe("pid", function() return syscall.getpid() end)
safe("page_size", function() return PAGE_SIZE end)
logline('{"probe":"env","done":true}')
"""

SYSCALL_PROBE_TEMPLATE = NETLOG_HEADER + r"""
local NUM = ${NUM}
local ok, ret = pcall(function()
    local f = func_wrap_with_rax(syscall.syscall_address, NUM)
    return f(0, 0, 0, 0, 0, 0)
end)
if not ok then
    logline(string.format('{"probe":"syscall","num":%d,"result":"lua_error","err":%q}',
        NUM, tostring(ret)))
else
    local errno, errstr = -1, "?"
    if ret == -1 then
        pcall(function()
            local errno_addr = libc_error()
            errno = read64(errno_addr)
            if errno > 0 and errno < 4096 then
                local str_addr = libc_strerror(errno)
                if str_addr ~= 0 then errstr = read_null_terminated_string(str_addr) end
            end
        end)
    end
    logline(string.format(
        '{"probe":"syscall","num":%d,"result":"ok","ret":"0x%X","errno":%d,"errstr":%q}',
        NUM, ret & 0xFFFFFFFFFFFFFFFF, errno, errstr))
end
"""

# Argument-class scan: for one syscall, walk a set of arg vectors and log the
# return value / errno for each. vecs are expressed as simple tokens.
ARGSCAN_PROBE_TEMPLATE = NETLOG_HEADER + r"""
local NUM = ${NUM}
local VECS = ${VECS}
local buf = malloc(0x1000)
local ok, _ = pcall(function() memset(buf, 0x41, 0x1000) end)
local function callv(v)
    local f = func_wrap_with_rax(syscall.syscall_address, NUM)
    return f(v[1], v[2], v[3], v[4], v[5], v[6])
end
for i, v in ipairs(VECS) do
    local ok, ret = pcall(callv, v)
    if not ok then
        logline(string.format('{"probe":"argscan","num":%d,"vec":%d,"result":"lua_error","err":%q}',
            NUM, i, tostring(ret)))
    else
        local errno, errstr = -1, "?"
        pcall(function()
            local errno_addr = libc_error()
            errno = read64(errno_addr)
            if errno > 0 and errno < 4096 then
                local str_addr = libc_strerror(errno)
                if str_addr ~= 0 then errstr = read_null_terminated_string(str_addr) end
            end
        end)
        logline(string.format(
            '{"probe":"argscan","num":%d,"vec":%d,"result":"ok","ret":"0x%X","errno":%d,"errstr":%q}',
            NUM, i, ret & 0xFFFFFFFFFFFFFFFF, errno, errstr))
    end
end
logline(string.format('{"probe":"argscan","num":%d,"done":true}', NUM))
"""

# No-op payload: logs a heartbeat only. Used to establish loader stability
# baseline (does the loader die on its own without any syscall probing?).
NOOP_PROBE_TEMPLATE = NETLOG_HEADER + r"""
local t0 = syscall.getpid()
logline(string.format('{"probe":"noop","i":${I},"pid":%d}', t0))
"""

# NULL-page mapping test: can the sandboxed process mmap address 0 with
# MAP_FIXED? If yes, the NULL-deref kill class (link/creat/lchown/...) can
# potentially be upgraded from DoS to kernel-controlled-read/code-exec by
# placing attacker data at low addresses.
NULLMAP_PROBE_TEMPLATE = NETLOG_HEADER + r"""
local function hx(v) return string.format("0x%X", v & 0xFFFFFFFFFFFFFFFF) end
local function try(label, addr, len, prot, flags, fd, pos)
    local ok, ret = pcall(function()
        return syscall.mmap(addr, len, prot, flags, fd, pos)
    end)
    if ok then
        local errno, errstr = -1, "?"
        if ret == -1 then
            pcall(function()
                local e = read64(libc_error())
                if e > 0 and e < 4096 then
                    errno = e
                    local sa = libc_strerror(e)
                    if sa ~= 0 then errstr = read_null_terminated_string(sa) end
                end
            end)
        end
        logline(string.format('{"probe":"nullmap","test":%q,"ok":true,"ret":%q,"errno":%d,"errstr":%q}',
            label, hx(ret), errno, errstr))
    else
        logline(string.format('{"probe":"nullmap","test":%q,"ok":false,"err":%q}', label, tostring(ret)))
    end
end
try("fixed_anon_rw", 0, 0x4000, 3, 0x10 | 0x1000, -1, 0)     -- MAP_FIXED|MAP_ANON at 0
try("fixed_anon_rx", 0, 0x4000, 1, 0x10 | 0x1000, -1, 0)     -- read-only variant
try("fixed_at_0x1000", 0x1000, 0x4000, 3, 0x10 | 0x1000, -1, 0)
try("fixed_at_0x10000", 0x10000, 0x4000, 3, 0x10 | 0x1000, -1, 0)
try("fixed_at_0x100000", 0x100000, 0x4000, 3, 0x10 | 0x1000, -1, 0)
try("fixed_at_0x1000000", 0x1000000, 0x4000, 3, 0x10 | 0x1000, -1, 0)
try("hint_zero_no_fixed", 0, 0x4000, 3, 0x1000, -1, 0)       -- hint only (control)
logline('{"probe":"nullmap","done":true}')
"""


def render(template: str, **subs) -> str:
    t = string.Template(template)
    return t.safe_substitute(**subs)


# --------------------------------------------------------------------------
# Networking helpers
# --------------------------------------------------------------------------

def send_payload(host: str, port: int, data: bytes, retries: int = 20) -> None:
    """Send a payload to the console loader. The loader handles one payload
    at a time; retry on connection-refused while it finishes the last one."""
    last_err = None
    for attempt in range(retries):
        try:
            with socket.create_connection((host, port), timeout=5) as s:
                s.sendall(data)
            return
        except (ConnectionRefusedError, TimeoutError, OSError) as e:
            last_err = e
            time.sleep(0.5)
    raise ConnectionError(f"could not reach loader at {host}:{port} after retries: {last_err}")


class UdpSink:
    """Captures probe result lines from the console's UDP log channel."""

    def __init__(self, port: int = UDP_LOG_PORT):
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", port))
        self.sock.settimeout(0.2)
        self.lines = []          # (timestamp, addr, text)
        self._seen = 0           # cursor: lines below this index were consumed
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", errors="replace")
            with self._lock:
                for chunk in text.splitlines():
                    if chunk:
                        self.lines.append((time.time(), addr[0], chunk))
                        print(f"  [udp] {chunk}", flush=True)

    def drain_new(self, mark_idx: int):
        with self._lock:
            new = self.lines[mark_idx:]
            mark_idx = len(self.lines)
        return mark_idx, new

    def wait_for(self, predicate, timeout: float):
        """Wait until a stored line matches predicate. Returns the line or None.
        Uses a persistent cursor so repeated calls keep advancing."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._lock:
                for i in range(self._seen, len(self.lines)):
                    _, _, text = self.lines[i]
                    if predicate(text):
                        self._seen = i + 1
                        return text
                self._seen = len(self.lines)
            time.sleep(0.05)
        return None

    def close(self):
        self._stop.set()
        self.sock.close()


def append_result(record: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(RESULTS_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    return {"next": 0, "done": [], "crashed": [], "last_host": None, "pc_ip": None}


def save_state(state: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def discover_pc_ip() -> str:
    """Best-effort LAN IP of this machine."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def loader_state(host: str, port: int = TCP_LOADER_PORT, timeout: float = 2.0) -> str:
    """Classify the console/loader state:
    'up'           -> loader accepts connections
    'down'         -> host answers with RST (console alive, game process dead)
    'console_down' -> no answer at all (kernel panic / console off)"""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            return "up"
    except ConnectionRefusedError:
        return "down"
    except (socket.timeout, TimeoutError, OSError):
        return "console_down"


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_send(args):
    with open(args.file, "rb") as f:
        data = f.read()
    print(f"[send] {len(data)} bytes -> {args.host}:{TCP_LOADER_PORT}")
    send_payload(args.host, TCP_LOADER_PORT, data)


def cmd_env(args):
    payload = render(ENV_PROBE_TEMPLATE,
                     PC_IP=args.pc_ip or discover_pc_ip(),
                     LOG_PORT=UDP_LOG_PORT)
    udp = UdpSink()
    try:
        print(f"[env] sending fingerprint probe to {args.host} (log server on udp/{UDP_LOG_PORT})")
        send_payload(args.host, TCP_LOADER_PORT, payload.encode())
        for _ in range(60):  # ~12s window
            line = udp.wait_for(lambda t: '"probe":"env"' in t, timeout=0.2)
            if line:
                try:
                    append_result(json.loads(line))
                except json.JSONDecodeError:
                    pass
                if '"done":true' in line:
                    break
        else:
            print("[env] no completion marker within timeout (loader may be busy)")
    finally:
        udp.close()


def cmd_enum(args):
    state = load_state()
    start = args.start if args.start is not None else state["next"]
    end = args.end
    timeout = args.timeout
    pc_ip = args.pc_ip or state.get("pc_ip") or discover_pc_ip()
    state["pc_ip"] = pc_ip
    state["last_host"] = args.host
    save_state(state)

    udp = UdpSink()
    total, crashed = 0, 0
    try:
        print(f"[enum] syscalls {start:#x}..{end:#x} on {args.host}, timeout {timeout}s, "
              f"log-server udp/{UDP_LOG_PORT}")
        for num in range(start, end + 1):
            reason = skip_reason(num)
            if reason:
                append_result({"probe": "syscall", "num": num, "name": syscall_name(num),
                               "result": "skipped", "reason": reason})
                state["done"].append(num)
                state["next"] = num + 1
                save_state(state)
                print(f"[enum] {num:#04x} {syscall_name(num):<28} SKIPPED ({reason})")
                continue
            payload = render(SYSCALL_PROBE_TEMPLATE,
                             PC_IP=pc_ip, LOG_PORT=UDP_LOG_PORT, NUM=num)
            t0 = time.time()
            try:
                send_payload(args.host, TCP_LOADER_PORT, payload.encode())
            except ConnectionError as e:
                print(f"[enum] ! loader unreachable at syscall {num:#x}: {e}")
                print("[enum] assuming console down. Reboot, relaunch game + loader, then: lc.py resume <host>")
                break
            pred = lambda t, n=num: (f'"probe":"syscall"' in t and f'"num":{n},' in t)
            line = udp.wait_for(pred, timeout=timeout)
            elapsed = time.time() - t0
            name = syscall_name(num)
            if line:
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    rec = {"probe": "syscall", "num": num, "raw": line}
                rec["name"] = name
                rec["elapsed_ms"] = int(elapsed * 1000)
                append_result(rec)
                state["done"].append(num)
                state["next"] = num + 1
                save_state(state)
                total += 1
                r = rec.get("result", "?")
                ret = rec.get("ret", "")
                err = rec.get("errstr", "")
                print(f"[enum] {num:#04x} {name:<28} {r:<9} ret={ret} {err}")
            else:
                # No UDP response. Distinguish real crash from loader flake:
                # check the loader, retry the probe once, then classify.
                st = loader_state(args.host)
                retried = False
                if st == "up":
                    print(f"[enum] {num:#04x} {name:<28} no response but loader up -> retrying once")
                    try:
                        send_payload(args.host, TCP_LOADER_PORT, payload.encode())
                        line = udp.wait_for(pred, timeout=timeout)
                        retried = True
                    except ConnectionError:
                        st = loader_state(args.host)
                if line:
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        rec = {"probe": "syscall", "num": num, "raw": line}
                    rec["name"] = name
                    rec["elapsed_ms"] = int((time.time() - t0) * 1000)
                    rec["retried"] = retried
                    append_result(rec)
                    state["done"].append(num)
                    state["next"] = num + 1
                    save_state(state)
                    total += 1
                    print(f"[enum] {num:#04x} {name:<28} ok-after-retry ret={rec.get('ret', '')} {rec.get('errstr', '')}")
                    continue
                crashed += 1
                st = loader_state(args.host)
                if st == "console_down":
                    cls = "kernel_panic/console_hang"
                elif st == "down":
                    cls = "process_killed"
                else:
                    cls = "loader_hung_or_no_response"
                state["crashed"].append(num)
                state["next"] = num + 1
                save_state(state)
                append_result({"probe": "syscall", "num": num, "name": name,
                               "result": cls,
                               "elapsed_ms": int((time.time() - t0) * 1000)})
                print(f"[enum] {num:#04x} {name:<28} *** NO RESPONSE ({timeout}s) -> {cls} ***")
                print("[enum] recorded; stopping.")
                if st == "console_down":
                    print("[enum] Console appears down: power-cycle -> game -> HALL OF FAME ->")
                elif st == "down":
                    print("[enum] Game process died, console alive: just relaunch game -> HALL OF FAME ->")
                else:
                    print("[enum] Loader alive but unresponsive (blocking syscall?). Close game, relaunch -> HALL OF FAME ->")
                print("[enum]   then run:  python lc.py resume <host>")
                break
        print(f"[enum] finished: {total} answered, {crashed} crashed/flagged "
              f"(results in {RESULTS_FILE})")
    finally:
        udp.close()


def cmd_resume(args):
    state = load_state()
    if args.host:
        state["last_host"] = args.host
    print(f"[resume] continuing at syscall {state['next']:#x} "
          f"({len(state['done'])} done, {len(state['crashed'])} flagged)")
    a = argparse.Namespace(host=state["last_host"], start=state["next"],
                           end=args.end or 0x2D2, timeout=args.timeout,
                           pc_ip=args.pc_ip)
    cmd_enum(a)


def build_arg_vectors(buf_known: bool):
    """Arg vectors for argscan. If buf_known, 'B' resolves to the malloc'd
    page; numeric tokens are literal; '-1' is 0xFFFFFFFFFFFFFFFF."""
    def tok(t):
        if t == "B":
            return "buf"
        if t.startswith("0x"):
            return t
        if t == "-1":
            return "0xFFFFFFFFFFFFFFFF"
        return t

    raw_vecs = [
        ["0", "0", "0", "0", "0", "0"],
        ["B", "0", "0", "0", "0", "0"],
        ["B", "0x1000", "0", "0", "0", "0"],
        ["B", "0x100000", "0", "0", "0", "0"],
        ["-1", "0", "0", "0", "0", "0"],
        ["1", "0", "0", "0", "0", "0"],
        ["0x4000", "0", "0", "0", "0", "0"],
        ["B", "B", "0", "0", "0", "0"],
        ["0", "B", "0", "0", "0", "0"],
    ]
    out = []
    for rv in raw_vecs:
        out.append("{" + ", ".join(tok(t) for t in rv) + "}")
    return "{\n" + ",\n".join(out) + "\n}"


def cmd_argscan(args):
    vecs = build_arg_vectors(True)
    payload = render(ARGSCAN_PROBE_TEMPLATE,
                     PC_IP=args.pc_ip or discover_pc_ip(),
                     LOG_PORT=UDP_LOG_PORT, NUM=args.num, VECS=vecs)
    udp = UdpSink()
    try:
        print(f"[argscan] syscall {args.num:#x} ({syscall_name(args.num)}) on {args.host}")
        send_payload(args.host, TCP_LOADER_PORT, payload.encode())
        for _ in range(60):
            line = udp.wait_for(lambda t: f'"probe":"argscan"' in t, timeout=0.2)
            if line:
                try:
                    append_result(json.loads(line))
                except json.JSONDecodeError:
                    pass
                if '"done":true' in line:
                    break
        else:
            print("[argscan] no completion marker within timeout")
    finally:
        udp.close()


def cmd_noop(args):
    """Stability baseline: send N no-op payloads, report per-payload latency."""
    count = args.count or 5
    udp = UdpSink()
    ok, dead = 0, 0
    try:
        for i in range(count):
            payload = render(NOOP_PROBE_TEMPLATE, PC_IP=args.pc_ip or discover_pc_ip(),
                             LOG_PORT=UDP_LOG_PORT, I=i)
            t0 = time.time()
            try:
                send_payload(args.host, TCP_LOADER_PORT, payload.encode())
            except ConnectionError as e:
                print(f"[noop] {i}: loader unreachable ({e})")
                break
            pred = lambda t, n=i: ('"probe":"noop"' in t and f'"i":{n},' in t)
            line = udp.wait_for(pred, timeout=args.timeout)
            elapsed = time.time() - t0
            if line:
                ok += 1
                print(f"[noop] {i}: OK {elapsed * 1000:.0f}ms")
            else:
                dead += 1
                st = loader_state(args.host)
                print(f"[noop] {i}: NO RESPONSE -> loader state: {st}")
                break
        print(f"[noop] baseline: {ok}/{count} answered, {dead} dead")
    finally:
        udp.close()


def cmd_probe1(args):
    """Single zero-arg syscall probe with classification. Used for retests
    and the NULL-triage queue."""
    num = args.num
    udp = UdpSink()
    try:
        payload = render(SYSCALL_PROBE_TEMPLATE,
                         PC_IP=args.pc_ip or discover_pc_ip(),
                         LOG_PORT=UDP_LOG_PORT, NUM=num)
        print(f"[probe1] {num:#04x} {syscall_name(num)} on {args.host}")
        t0 = time.time()
        try:
            send_payload(args.host, TCP_LOADER_PORT, payload.encode())
        except ConnectionError as e:
            print(f"[probe1] loader unreachable: {e}")
            return
        pred = lambda t, n=num: (f'"probe":"syscall"' in t and f'"num":{n},' in t)
        line = udp.wait_for(pred, timeout=args.timeout)
        if line:
            rec = json.loads(line)
            rec["name"] = syscall_name(num)
            rec["elapsed_ms"] = int((time.time() - t0) * 1000)
            append_result(rec)
            print(f"[probe1] VERDICT: ok  ret={rec.get('ret')} errno={rec.get('errno')} {rec.get('errstr')}")
            return
        st = loader_state(args.host)
        if st == "up":
            print("[probe1] no response, loader up -> retrying once")
            try:
                send_payload(args.host, TCP_LOADER_PORT, payload.encode())
                line = udp.wait_for(pred, timeout=args.timeout)
            except ConnectionError:
                st = loader_state(args.host)
        if line:
            rec = json.loads(line)
            rec["name"] = syscall_name(num)
            append_result(rec)
            print(f"[probe1] VERDICT: ok-after-retry  ret={rec.get('ret')} {rec.get('errstr')}")
            return
        cls = {"console_down": "KERNEL_PANIC/CONSOLE_HANG",
               "down": "PROCESS_KILLED",
               "up": "NO_RESPONSE"}.get(st, st)
        append_result({"probe": "syscall", "num": num, "name": syscall_name(num),
                       "result": cls.lower()})
        print(f"[probe1] VERDICT: {cls}")
    finally:
        udp.close()


P3_DIR = os.path.join(HERE, "..", "lua", "probes")


def cmd_p3(args):
    """Run a Phase-3 probe payload from lab/lua/probes/<name>.lua.tpl.
    Renders ${PC_IP}/${LOG_PORT}, sends, captures UDP results, classifies."""
    path = os.path.join(P3_DIR, args.name + ".lua.tpl")
    if not os.path.exists(path):
        print(f"[p3] no such probe: {path}")
        return
    with open(path, encoding="utf-8") as f:
        tpl = f.read()
    payload = render(tpl, PC_IP=args.pc_ip or discover_pc_ip(), LOG_PORT=UDP_LOG_PORT,
                     NUM=getattr(args, "num", None) or "0",
                     MODE=getattr(args, "mode", None) or "0")
    udp = UdpSink()
    try:
        print(f"[p3] running {args.name} on {args.host}")
        try:
            send_payload(args.host, TCP_LOADER_PORT, payload.encode())
        except ConnectionError as e:
            print(f"[p3] loader unreachable: {e}")
            return
        t0 = time.time()
        got = 0
        while time.time() - t0 < args.timeout and got < 500:
            line = udp.wait_for(lambda t: '"probe":"p3"' in t, timeout=0.2)
            if line:
                got += 1
                print(f"  {line}")
                if '"done":true' in line:
                    break
        if got == 0:
            st = loader_state(args.host)
            cls = {"console_down": "KERNEL_PANIC", "down": "PROCESS_KILLED",
                   "up": "NO_RESPONSE/hang"}.get(st, st)
            print(f"[p3] no results -> {cls}")
    finally:
        udp.close()


def cmd_nullmap(args):
    """Test whether the sandbox allows mapping address 0 (NULL-page upgrade
    check for the NULL-deref kill class)."""
    udp = UdpSink()
    try:
        payload = render(NULLMAP_PROBE_TEMPLATE,
                         PC_IP=args.pc_ip or discover_pc_ip(),
                         LOG_PORT=UDP_LOG_PORT)
        print(f"[nullmap] probing NULL-page mmap on {args.host}")
        send_payload(args.host, TCP_LOADER_PORT, payload.encode())
        done = False
        for _ in range(60):
            line = udp.wait_for(lambda t: '"probe":"nullmap"' in t, timeout=0.2)
            if line:
                try:
                    append_result(json.loads(line))
                except json.JSONDecodeError:
                    pass
                if '"done":true' in line:
                    done = True
                    break
        if not done:
            st = loader_state(args.host)
            print(f"[nullmap] no completion marker; loader state: {st}")
    finally:
        udp.close()


def cmd_netcheck(args):
    """Diagnose why the loader port isn't reachable."""
    import ipaddress
    print(f"[netcheck] target {args.host}:{TCP_LOADER_PORT}")
    try:
        ip = ipaddress.ip_address(args.host)
        print(f"[netcheck] {args.host} parses as IPv{ip.version}")
    except ValueError:
        print(f"[netcheck] {args.host} is not an IP literal; is it the console's address?")
        print("[netcheck] on the PS5: Settings > Network > Connection Status > View Connection Status")
        return
    # TCP connect test with an explicit short timeout
    t0 = time.time()
    try:
        with socket.create_connection((args.host, TCP_LOADER_PORT), timeout=4) as s:
            dt = (time.time() - t0) * 1000
            print(f"[netcheck] TCP {args.host}:{TCP_LOADER_PORT} CONNECTED in {dt:.0f}ms "
                  f"-> loader IS listening. Run: python lc.py env {args.host}")
            return
    except ConnectionRefusedError:
        print(f"[netcheck] TCP {args.host}:{TCP_LOADER_PORT} REFUSED")
        print("[netcheck] The host is up but the Luac0re loader is NOT listening. Checklist:")
        print("  1. Is the Luac0re dialog visible on the console screen?")
        print("     ('Remote Lua Loader ... Listening: <ip>:9026')")
        print("  2. If the game booted normally with no dialog: the modified save was not")
        print("     loaded. Re-check: resigner used your 16-hex ACCOUNT ID, files copied to")
        print("     PS4\\SAVEDATA\\<ACCOUNT_ID>\\CUSA03474\\ on the USB, import done via")
        print("     Settings > Saved Data (PS4) > USB Drive > Copy to Console Storage,")
        print("     and the region matches (US CUSA03474 / EU CUSA03492).")
        print("  3. Then launch the game and go to OPTIONS -> HALL OF FAME.")
        print("  4. If the dialog said 'JIT exploit failed', the JIT path is unhappy on your")
        print("     firmware - tell me the exact dialog text and your FW version.")
        print("  5. If the dialog shows a DIFFERENT IP than 10.10.10.145, use the IP the")
        print("     dialog shows.")
        return
    except socket.timeout:
        print(f"[netcheck] TCP {args.host}:{TCP_LOADER_PORT} TIMEOUT")
        print("[netcheck] Nothing answered. The IP is probably wrong or the console is off/asleep.")
        print("[netcheck] On the PS5: Settings > Network > Connection Status > View Connection Status")
        print("[netcheck] The console and PC must be on the same LAN (no guest-WiFi isolation).")
        return
    except OSError as e:
        print(f"[netcheck] error: {e}")
        return


def main():
    ap = argparse.ArgumentParser(description="PS5 14.23 research client (Luac0re)")
    ap.add_argument("--pc-ip", help="PC IP the console should log to (default: auto-detect)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_send = sub.add_parser("send", help="send a raw .lua payload")
    p_send.add_argument("host")
    p_send.add_argument("file")

    p_env = sub.add_parser("env", help="fingerprint the console")
    p_env.add_argument("host")

    p_enum = sub.add_parser("enum", help="syscall crash-oracle scan")
    p_enum.add_argument("host")
    p_enum.add_argument("--start", type=lambda s: int(s, 0), default=None)
    p_enum.add_argument("--end", type=lambda s: int(s, 0), default=0x2D2)
    p_enum.add_argument("--timeout", type=float, default=8.0)

    p_res = sub.add_parser("resume", help="continue a previous enum after reboot")
    p_res.add_argument("host", nargs="?")
    p_res.add_argument("--end", type=lambda s: int(s, 0), default=None)
    p_res.add_argument("--timeout", type=float, default=8.0)

    p_arg = sub.add_parser("argscan", help="argument-class scan of one syscall")
    p_arg.add_argument("host")
    p_arg.add_argument("num", type=lambda s: int(s, 0))

    p_net = sub.add_parser("netcheck", help="diagnose loader connectivity")
    p_net.add_argument("host")

    p_noop = sub.add_parser("noop", help="stability baseline (no-op payloads)")
    p_noop.add_argument("host")
    p_noop.add_argument("--count", type=int, default=None)
    p_noop.add_argument("--timeout", type=float, default=6.0)

    p_p1 = sub.add_parser("probe1", help="single zero-arg syscall probe (retest/triage)")
    p_p1.add_argument("host")
    p_p1.add_argument("num", type=lambda s: int(s, 0))
    p_p1.add_argument("--timeout", type=float, default=6.0)

    p_nm = sub.add_parser("nullmap", help="test NULL-page mmap (upgrade check)")
    p_nm.add_argument("host")

    p_p3 = sub.add_parser("p3", help="run a Phase-3 probe payload (lab/lua/probes/<name>.lua.tpl)")
    p_p3.add_argument("host")
    p_p3.add_argument("name")
    p_p3.add_argument("--timeout", type=float, default=15.0)
    p_p3.add_argument("--num", default=None, help="syscall number for call1 probe (hex ok)")
    p_p3.add_argument("--mode", default=None, help="arg pattern for call1 probe")

    args = ap.parse_args()
    if args.cmd == "send":
        cmd_send(args)
    elif args.cmd == "env":
        cmd_env(args)
    elif args.cmd == "enum":
        cmd_enum(args)
    elif args.cmd == "resume":
        cmd_resume(args)
    elif args.cmd == "argscan":
        cmd_argscan(args)
    elif args.cmd == "netcheck":
        cmd_netcheck(args)
    elif args.cmd == "noop":
        cmd_noop(args)
    elif args.cmd == "probe1":
        cmd_probe1(args)
    elif args.cmd == "nullmap":
        cmd_nullmap(args)
    elif args.cmd == "p3":
        cmd_p3(args)


if __name__ == "__main__":
    main()

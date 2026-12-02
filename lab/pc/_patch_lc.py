import re

path = r"C:\Users\BBC\Desktop\PS5 14.23\lab\pc\lc.py"
src = open(path, encoding="utf-8").read()

start_marker = "# PS4/PS5 (FreeBSD 9-derived) syscall number -> name map."
start = src.find(start_marker)
assert start != -1, "start marker not found"
# back up to the separator comment line before it
start = src.rfind("# ----", 0, start)

end_marker = '0x25a: "randomized_path[!]",\n}'
end = src.find(end_marker)
assert end != -1, "end marker not found"
end += len(end_marker)

new_block = '''# --------------------------------------------------------------------------
# PS5 syscall table loaded from syscalls_ps5.json (garlicsaves.com dump,
# 723 entries, FreeBSD-9-derived numbering incl. Sony custom syscalls).
# --------------------------------------------------------------------------
def _load_syscall_table():
    path = os.path.join(HERE, "syscalls_ps5.json")
    with open(path, encoding="utf-8") as f:
        rows = json.load(f)
    return {r["num"]: r["name"] for r in rows}


SYSCALL_NAMES = _load_syscall_table()
'''

src = src[:start] + new_block + src[end:]

# replace skip set with explicit + class-based logic
old_skip = '''# Syscalls that must NOT be called with six zero args:
#  0x0   sys_syscall dispatcher: code=0 -> recursive dispatch -> kernel panic
#  0x1   exit(0) -> terminates the loader process (game "crashes")
#  0x2   fork()  -> forked child inherits the accept loop -> duplicate loaders
#  0x37  reboot(0) -> RB_AUTOBOOT; would reboot the console mid-scan
#  0x1af thr_exit(NULL) -> kills the loader's thread
#  0x3d  chroot(0)? unknown identity, skip until argscan
SKIP_SYSCALLS = {0x0, 0x1, 0x2, 0x37, 0x1af}'''
new_skip = '''# Explicitly unsafe with six zero args:
#  0x0   sys_syscall dispatcher: code=0 -> recursive dispatch -> kernel panic (verified)
#  0x1   sys_exit(0) -> terminates the loader process (game "crashes")
#  0x2   sys_fork()  -> forked child inherits the accept loop -> duplicate loaders
#  0x8   sys_compat.creat(NULL,0) -> kernel panic (verified on 14.23)
#  0x37  sys_reboot(0) -> RB_AUTOBOOT; would reboot the console mid-scan
#  0x42  sys_vfork()  -> parent blocks until child execs/exits -> loader hangs
#  0x1af sys_thr_exit(NULL) -> kills the loader's thread
SKIP_SYSCALLS = {0x0, 0x1, 0x2, 0x8, 0x37, 0x42, 0x1AF}


def skip_reason(num: int):
    """Return a reason string if this syscall should be skipped in pass 1."""
    if num in SKIP_SYSCALLS:
        return "explicit skip (unsafe with zero args)"
    name = syscall_name(num)
    # Deprecated FreeBSD compat/obsolete thunks. sys_compat.creat (0x08)
    # panics on zero args; the rest of the family is likely to behave the
    # same. Deferred to targeted argscan in pass 2.
    for pat in ("sys_compat", "sys_obs_", "sys_obsolete"):
        if name.startswith(pat):
            return "deprecated thunk class (panic-risk pattern, deferred)"
    return None'''

assert old_skip in src, "old skip block not found"
src = src.replace(old_skip, new_skip)

# use skip_reason in cmd_enum
old_use = '''            if num in SKIP_SYSCALLS:
                append_result({"probe": "syscall", "num": num, "name": syscall_name(num),
                               "result": "skipped", "reason": "unsafe with zero args"})
                state["done"].append(num)
                state["next"] = num + 1
                save_state(state)
                print(f"[enum] {num:#04x} {syscall_name(num):<28} SKIPPED (unsafe with zero args)")
                continue'''
new_use = '''            reason = skip_reason(num)
            if reason:
                append_result({"probe": "syscall", "num": num, "name": syscall_name(num),
                               "result": "skipped", "reason": reason})
                state["done"].append(num)
                state["next"] = num + 1
                save_state(state)
                print(f"[enum] {num:#04x} {syscall_name(num):<28} SKIPPED ({reason})")
                continue'''
assert old_use in src, "old skip use not found"
src = src.replace(old_use, new_use)

# extend default scan range to the full table
src = src.replace('default=0x260)', 'default=0x2D2)')
src = src.replace('args.end or 0x260, timeout=args.timeout,', 'args.end or 0x2D2, timeout=args.timeout,')

open(path, "w", encoding="utf-8").write(src)
print("lc.py updated")

"""Disassemble the three shellcode snippets from exec12 exactly as the Lua
probe builds them (after fixing the Lua-index quirk in the mirror)."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

md = Cs(CS_ARCH_X86, CS_MODE_64)

OUT = 0x000020002A1000
NAME = 0x000020002A1100


def build(fn):
    code, labels, fixups = [], {}, []

    def db(*bs):
        code.extend(b & 0xFF for b in bs)

    def dq(v):
        for i in range(8):
            db((v >> (8 * i)) & 0xFF)

    def mark(n):
        labels[n] = len(code)

    def rel8(op, n):
        code.append(op)
        code.append(0)
        fixups.append((len(code), n))

    fn(db, dq, mark, rel8)
    for idx, name in fixups:
        rel = labels[name] - idx
        assert -128 <= rel <= 127
        code[idx - 1] = rel & 0xFF
    return bytes(code)


def s1(db, dq, mark, rel8):
    db(0x49, 0xBF); dq(OUT + 0x00)
    db(0xB8, 0x14, 0x00, 0x00, 0x00)
    db(0x0F, 0x05)
    db(0x49, 0x89, 0x07)
    db(0xC3)


def s2(db, dq, mark, rel8):
    db(0x49, 0xBF); dq(OUT + 0x10)
    db(0x48, 0xBE); dq(NAME)
    db(0x48, 0x89, 0xF7)
    db(0x31, 0xD2)
    db(0x4D, 0x89, 0xFA)
    db(0xB8, 0x1A, 0x02, 0x00, 0x00)
    db(0x0F, 0x05)
    db(0x49, 0x89, 0x47, 0x08)
    db(0xC3)


def s3(db, dq, mark, rel8):
    db(0x49, 0xBC); dq(OUT + 0x20)
    db(0x49, 0xBD); dq(OUT + 0x28)
    db(0x49, 0xBE); dq(OUT + 0x30)
    mark("loop")
    db(0xB8, 0x14, 0x00, 0x00, 0x00)
    db(0x0F, 0x05)
    db(0x49, 0x89, 0x45, 0x00)
    db(0x49, 0xFF, 0x04, 0x24)
    db(0x49, 0x8B, 0x06)
    db(0x48, 0x85, 0xC0)
    rel8(0x74, "loop")
    db(0x31, 0xC0)
    db(0xC3)


for name, fn in (("sync_getpid", s1), ("sync_evf_create", s2), ("thread_getpid", s3)):
    data = build(fn)
    print(f"--- {name} ({len(data)} bytes)")
    for ins in md.disasm(data, 0):
        print(f"  {ins.address:04x}: {ins.bytes.hex():<22} {ins.mnemonic} {ins.op_str}")

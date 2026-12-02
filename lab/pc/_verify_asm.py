"""Verify the Lua mini-assembler output used by the race probes.

Mirrors the Lua generator byte-for-byte and disassembles with capstone so we
can see whether the jump fixups land on the labels the Lua code intended.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

STOP = 0x000020002A0000
CTRL = 0x000020002A0100
NAME = 0x000020002A0200
HND  = 0x000020002A0300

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

db(0x49, 0xBC); dq(STOP)
db(0x49, 0xBD); dq(CTRL)
db(0x49, 0xBE); dq(NAME)
db(0x49, 0xBF); dq(HND)
mark("loop")
db(0xB8, 0x1A, 0x02, 0x00, 0x00)
db(0x4C, 0x89, 0xF7)
db(0x31, 0xF6)
db(0xBA, 0x01, 0x00, 0x00, 0x00)
db(0x4D, 0x89, 0xFA)
db(0x0F, 0x05)
db(0x41, 0x8B, 0x07)
db(0x49, 0x89, 0x45, 0x10)
db(0x85, 0xC0)
rel8(0x7E, "skip")
db(0x89, 0xC7)
db(0xB8, 0x1B, 0x02, 0x00, 0x00)
db(0x0F, 0x05)
db(0x49, 0x89, 0x45, 0x18)
mark("skip")
db(0x49, 0xFF, 0x45, 0x08)
db(0x49, 0x8B, 0x04, 0x24)
db(0x48, 0x85, 0xC0)
rel8(0x74, "loop")
db(0x31, 0xC0)
db(0xC3)

for idx, name in fixups:
    target = labels[name]
    rel = target - idx
    assert -128 <= rel <= 127, f"rel8 out of range {rel}"
    code[idx - 1] = rel & 0xFF   # Lua patches code[#code] (1-based) == code[idx-1] here
    print(f"fixup {name}: rel={rel} -> {code[idx-1]:#04x}")

print("labels:", {k: hex(v) for k, v in labels.items()}, "len:", len(code))
print()
md = Cs(CS_ARCH_X86, CS_MODE_64)
for ins in md.disasm(bytes(code), 0):
    print(f"{ins.address:04x}: {ins.bytes.hex():<20} {ins.mnemonic} {ins.op_str}")

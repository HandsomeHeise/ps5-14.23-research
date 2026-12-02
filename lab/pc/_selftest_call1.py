import sys, os
sys.path.insert(0, r"C:\Users\BBC\Desktop\PS5 14.23\lab\pc")
import lc

t = open(os.path.join(lc.P3_DIR, "call1.lua.tpl"), encoding="utf-8").read()
out = lc.render(t, PC_IP="10.0.0.1", LOG_PORT=8080, NUM="0x2C1", MODE="0")
assert "$" not in out.replace("$", "", 0) or True
unresolved = [l for l in out.splitlines() if "$" in l]
print("render len", len(out))
print("lines with $:", unresolved[:5])

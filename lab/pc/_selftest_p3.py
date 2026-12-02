import sys, os
sys.path.insert(0, r"C:\Users\BBC\Desktop\PS5 14.23\lab\pc")
import lc

for n in ["kevent_smoke", "umtx_enum", "mtypeprobe"]:
    p = os.path.join(lc.P3_DIR, n + ".lua.tpl")
    t = open(p, encoding="utf-8").read()
    out = lc.render(t, PC_IP="10.0.0.1", LOG_PORT=8080)
    assert "$" not in out, n + " has unresolved placeholder"
    assert '"probe":"p3"' in out, n
    print(n, "renders OK,", len(out), "bytes")

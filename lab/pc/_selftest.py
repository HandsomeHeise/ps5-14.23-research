import sys
sys.path.insert(0, r"C:\Users\BBC\Desktop\PS5 14.23\lab\pc")
import lc

n = lc.render(lc.NOOP_PROBE_TEMPLATE, PC_IP="10.0.0.1", LOG_PORT=8080, I=2)
assert '"i":2,' in n, n[:300]
assert "{{" not in n
p = lc.render(lc.SYSCALL_PROBE_TEMPLATE, PC_IP="10.0.0.1", LOG_PORT=8080, NUM=0x3C)
assert "local NUM = 60" in p
print("noop + probe1 templates OK")

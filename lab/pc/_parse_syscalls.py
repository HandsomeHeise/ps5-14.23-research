import json
import re

html = open(r"C:\Users\BBC\Desktop\PS5 14.23\lab\pc\syscalls_ps5.html", encoding="utf-8").read()

rows = re.findall(
    r'<td class="syscall-num">(\d+)</td>\s*<td class="syscall-num">(0x[0-9A-Fa-f]+)</td>\s*<td class="syscall-name">([A-Za-z0-9_.]+)</td>',
    html,
)

out = []
seen = set()
for dec, hex_, name in rows:
    n = int(dec)
    if n in seen:
        continue
    seen.add(n)
    out.append({"num": n, "hex": hex_, "name": name})

out.sort(key=lambda r: r["num"])
with open(r"C:\Users\BBC\Desktop\PS5 14.23\lab\pc\syscalls_ps5.json", "w") as f:
    json.dump(out, f, indent=1)

print(f"parsed {len(out)} syscalls")
print("first:", out[0])
print("0x08:", next(r for r in out if r["num"] == 8))
print("0x296:", next(r for r in out if r["num"] == 0x296))
print("last:", out[-1])

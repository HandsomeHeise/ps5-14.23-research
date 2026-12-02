import json, os, sys

SRC = sys.argv[1]
OUT = sys.argv[2]
os.makedirs(OUT, exist_ok=True)

chunks = {}
dents = []
for line in open(SRC, encoding="utf-8", errors="replace"):
    i = line.find('{"probe"')
    if i < 0:
        continue
    try:
        o = json.loads(line[i:].strip())
    except Exception:
        continue
    if o.get("c") == "chunk":
        chunks.setdefault(o["path"], {})[o["off"]] = bytes.fromhex(o["hex"])
    elif o.get("c") == "dents":
        dents.append(o)

for path, d in chunks.items():
    data = b"".join(d[k] for k in sorted(d))
    rel = path.replace("/savedata0/lua/", "").replace("/", "__")
    dest = os.path.join(OUT, rel)
    with open(dest, "wb") as f:
        f.write(data)
    print(rel, len(data))

for o in dents:
    raw = bytes.fromhex(o["hex"])
    with open(os.path.join(OUT, "..", "dents_%s_%d.bin" % (o["dir"].replace("/", "_"), o["i"])), "wb") as f:
        f.write(raw)
    print("dents", o["dir"], o["i"], len(raw))

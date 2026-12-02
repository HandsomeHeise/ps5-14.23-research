-- race2: single-thread control run for race1.  Same shellcode, N=1 thread,
-- heartbeat + first results logged while it runs, short duration.
local PC_IP = "${PC_IP}"
local function htons(p) return ((p << 8) | (p >> 8)) & 0xFFFF end
local function parse_ip_le(ip)
    local a,b,c,d = ip:match("(%d+)%.(%d+)%.(%d+)%.(%d+)")
    return (d<<24) | (c<<16) | (b<<8) | a
end
local log_sock = create_socket(AF_INET, SOCK_DGRAM, 0)
local log_addr = malloc(16)
write8(log_addr + 1, 2)
write16(log_addr + 2, htons(${LOG_PORT}))
write32(log_addr + 4, parse_ip_le(PC_IP))
local function logline(s)
    print(s)
    pcall(syscall.sendto, log_sock, s .. "\n", #s + 1, 0, log_addr, 16)
end
local function ev(c, extra)
    logline(string.format('{"probe":"p3","name":"race","c":%q%s}', c, extra or ""))
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end

local code, labels, fixups = {}, {}, {}
local function db(...) for _, b in ipairs({ ... }) do code[#code + 1] = b & 0xFF end end
local function dq(v) for i = 0, 7 do db((v >> (8 * i)) & 0xFF) end end
local function mark(n) labels[n] = #code end
local function rel8(op, n) code[#code + 1] = op; code[#code + 1] = 0; fixups[#fixups + 1] = { idx = #code, name = n } end
local function assemble()
    for _, f in ipairs(fixups) do
        local rel = labels[f.name] - f.idx
        assert(rel >= -128 and rel <= 127, "rel8 out of range")
        code[f.idx] = rel & 0xFF
    end
    local t = {}
    for i = 1, #code do t[i] = string.char(code[i]) end
    return table.concat(t)
end

local base_fd_buf = jit_malloc(8)
local rw_fd_buf = jit_malloc(8)
local rx_fd_buf = jit_malloc(8)
local rw_addr_buf = jit_malloc(8)
local rx_addr_buf = malloc(8)
local name_buf = jit_malloc(16)
jit_write_buffer(name_buf, "race2")
local cret = jit_sceKernelJitCreateSharedMemory(name_buf, 0x8000, 7, base_fd_buf)
local base_fd = jit_read32(base_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 3, rw_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 5, rx_fd_buf)
jit_sceKernelJitMapSharedMemory(jit_read32(rw_fd_buf), 3, rw_addr_buf)
local rw_addr = jit_read64(rw_addr_buf)
local main_rx_fd = jit_send_recv_fd(jit_read32(rx_fd_buf), NEW_JIT_SOCK, NEW_MAIN_SOCK)
sceKernelJitMapSharedMemory(main_rx_fd, 5, rx_addr_buf)
local rx_addr = read64(rx_addr_buf)
ev("boot", string.format(',"cret":%d,"pid":%d,"rx":%s', cret, syscall.getpid(0), hx(rx_addr)))
if rx_addr == 0 or rx_addr > 0x800000000000 then ev("map_fail"); ev("done"); return end

local function write_code(addr, bytes)
    local i = 0
    while i < #bytes do
        local chunk = bytes:sub(i + 1, i + 8)
        while #chunk < 8 do chunk = chunk .. "\xCC" end
        local v = 0
        for j = 8, 1, -1 do v = (v << 8) | chunk:byte(j) end
        jit_write64(addr + i, v)
        i = i + 8
    end
end

local ctrl = malloc(0x40)
local stop = ctrl + 0x00
local count = ctrl + 0x08
local last_create = ctrl + 0x10
local last_delete = ctrl + 0x18
write64(stop, 0); write64(count, 0); write64(last_create, 0); write64(last_delete, 0)

local oname = malloc(32)
write_string(oname, "raceobj")

local entry = rx_addr + 0x200
db(0x49, 0xBC); dq(stop)
db(0x49, 0xBD); dq(ctrl)
db(0x49, 0xBE); dq(oname)
mark("loop")
db(0xB8, 0x1A, 0x02, 0x00, 0x00)
db(0x4C, 0x89, 0xF7)
db(0x31, 0xF6)
db(0x31, 0xD2)
db(0x0F, 0x05)
db(0x49, 0x89, 0x45, 0x10)
db(0x48, 0x85, 0xC0)
rel8(0x7E, "skip")
db(0x48, 0x89, 0xC7)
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
local sc = assemble()
write_code(entry, sc)
ev("sc", string.format(',"entry":%s,"len":%d', hx(entry), #sc))

local thr = malloc(8)
write64(thr, 0)
local tname = malloc(16)
write_string(tname, "racer1")
local ok, ret = pcall(function() return scePthreadCreate(thr, 0, entry, 0, tname) end)
ev("create", string.format(',"ok":%s,"ret":%d', tostring(ok), tonumber(ret) or -999))

for i = 1, 5 do
    microsleep(20000)
    local c = read64(count)
    local lc, ld = read64(last_create), read64(last_delete)
    ev("hb", string.format(',"i":%d,"count":%d,"create":%s,"del":%s', i, c, hx(lc), hx(ld)))
end
write64(stop, 1)
microsleep(50000)
ev("final", string.format(',"count":%d,"create":%s,"del":%s',
    read64(count), hx(read64(last_create)), hx(read64(last_delete))))
pcall(function() scePthreadJoin(read64(thr), 0) end)
ev("joined")

-- lifecycle checks after the churn
local buf = malloc(8)
local function cs(n, a, b, c)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    if c then return f(a, b, c) end
    if b then return f(a, b) end
    if a then return f(a) end
    return f()
end
local a = cs(0x21A, oname, 0, 0)
ev("evf_a", string.format(',"id":%s', hx(a)))
ev("evf_a_del", string.format(',"ret":%d', cs(0x21B, a)))
ev("evf_a_set_stale", string.format(',"ret":%d', cs(0x220, a, 1)))
ev("evf_a_del_stale", string.format(',"ret":%d', cs(0x21B, a)))
local s = cs(0x225, oname, 0, 1)
ev("osem_create", string.format(',"id":%s', hx(s)))
if s and s > 0 then
    ev("osem_post", string.format(',"ret":%d', cs(0x22B, s, 1)))
    ev("osem_trywait", string.format(',"ret":%d', cs(0x22A, s, buf)))
    ev("osem_del", string.format(',"ret":%d', cs(0x226, s)))
    ev("osem_post_stale", string.format(',"ret":%d', cs(0x22B, s, 1)))
    local s2 = cs(0x225, oname, 0, 1)
    ev("osem_recreate", string.format(',"id":%s,"same":%s', hx(s2), tostring(s2 == s)))
    cs(0x226, s2)
end
ev("done")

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
    logline(string.format('{"probe":"p3","name":"exec","c":%q%s}', c, extra or ""))
end
local function sx(v)
    if type(v) ~= "number" then return string.format("%q", tostring(v)) end
    return string.format("%d", v)
end
local outm = malloc(0x40)
local function rawsys(n, a, b, c, d)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    if d then return f(a, b, c, d) end
    if c then return f(a, b, c) end
    if b then return f(a, b) end
    if a then return f(a) end
    return f()
end
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
local function pv(name, addr)
    memset(outm, 0, 0x40)
    local r = rawsys(0x223, addr, outm)
    if r ~= 0 then
        ev("pv_" .. name, string.format(',"addr":"0x%X","ret":%s,"errno":%d', addr, sx(r), errno_now()))
        return -1
    end
    ev("pv_" .. name, string.format(',"addr":"0x%X","start":"0x%X","end":"0x%X","prot":%d',
        addr, read64(outm), read64(outm + 8), read32(outm + 16) & 0xFF))
    return 0
end
local function q(addr)
    return string.format("%016X", jit_read64(addr))
end

-- ------------------------------------------------------------------
-- A. jitshm_create through the EBOOT import, with a real name
-- ------------------------------------------------------------------
local namebuf = malloc(0x40)
write_string(namebuf, "jitbuf")
local out = malloc(0x100)
local function outhex(tag)
    ev(tag, string.format(',"b0":"0x%X","b8":"0x%X","b16":"0x%X"',
        read64(out), read64(out + 8), read64(out + 16)))
end

memset(out, 0, 0x100)
local rc = jit_sceKernelJitCreateSharedMemory(namebuf, 0x10000, 7, out)
ev("jit_create_name", string.format(',"ret":%s,"errno":%d', sx(rc), errno_now()))
outhex("jit_create_name_out")

memset(out, 0, 0x100)
write32(out, 0xDEADBEEF)
local rc2 = jit_sceKernelJitCreateSharedMemory(0, 0x10000, 7, out)
ev("jit_create_null", string.format(',"ret":%s,"out32":%d,"errno":%d', sx(rc2), read32(out), errno_now()))
outhex("jit_create_null_out")

-- ------------------------------------------------------------------
-- B. raw syscalls 0x215 / 0x216
-- ------------------------------------------------------------------
local fd = -1
local r = rawsys(0x215, 0, 0x10000, 7)
ev("raw_jitshm_create", string.format(',"ret":%s,"errno":%d', sx(r), errno_now()))
if r >= 0 then
    fd = r
    local r2 = rawsys(0x216, fd, 3)
    ev("raw_jitshm_alias", string.format(',"ret":%s,"errno":%d', sx(r2), errno_now()))
    local r3 = rawsys(0x216, fd, 7)
    ev("raw_jitshm_alias7", string.format(',"ret":%s,"errno":%d', sx(r3), errno_now()))

    local m = syscall.mmap(0, 0x10000, 5, 0x1, fd, 0)
    ev("raw_mmap_x", string.format(',"ret":%s,"errno":%d', sx(m), errno_now()))
    if m > 0 and m < 0x800000000000 then pv("raw_x", m) end
    if r2 >= 0 then
        local m2 = syscall.mmap(0, 0x10000, 3, 0x1, r2, 0)
        ev("raw_mmap_w", string.format(',"ret":%s,"errno":%d', sx(m2), errno_now()))
        if m2 > 0 and m2 < 0x800000000000 then pv("raw_w", m2) end
    end
end

-- ------------------------------------------------------------------
-- C. what is inside the 256 KB R+X region and the 32 MB region?
-- ------------------------------------------------------------------
local base = 0x9009D8000
local tail = 0x900A18000
for a = base, tail - 0x4000, 0x4000 do
    local v0, v1 = jit_read64(a), jit_read64(a + 8)
    local code = "?"
    if v0 == 0x0B0F0B0F0B0F0B0F or v0 == 0x0B0F0B0F0B0F0B0F then code = "ud2fill" end
    if v0 == 0xB0F0B0F0B0F0B0F0 then code = "b0f0fill" end
    if v0 == 0 then code = "zero" end
    if code == "?" then code = "code" end
    ev("scan256", string.format(',"addr":"0x%X","c":%q,"v0":"0x%X","v1":"0x%X"', a, code, v0, v1))
end

local big = 0x900A1C000
for a = big, big + 0x80000, 0x8000 do
    local v0 = jit_read64(a)
    local code = "?"
    if v0 == 0xB0F0B0F0B0F0B0F0 then code = "b0f0fill" end
    if v0 == 0x0B0F0B0F0B0F0B0F then code = "ud2fill" end
    if v0 == 0 then code = "zero" end
    if code == "?" then code = "code" end
    ev("scan32m", string.format(',"addr":"0x%X","c":%q,"v0":"0x%X"', a, code, v0))
end

-- mapping edges around the interesting area
pv("edge1", 0x9009D4000)
pv("edge2", 0x9009D8000)
pv("edge3", 0x900A14000)
pv("edge4", 0x900A18000)
pv("edge5", 0x900A1C000)
pv("edge6", 0x900A24000)

ev("done")

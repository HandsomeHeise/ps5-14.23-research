-- dmem1: does sceKernelMapDirectMemory accept a physical address we never
-- allocated?  All accesses to the mapped pages go through the kernel
-- (write() copies from user, read() copies into user), so a bad mapping shows
-- up as EFAULT instead of killing the process.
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
    logline(string.format('{"probe":"p3","name":"dm","c":%q%s}', c, extra or ""))
end
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end
local function rawsys(n, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    local a = { ... }
    if #a == 6 then return f(a[1], a[2], a[3], a[4], a[5], a[6]) end
    if #a == 5 then return f(a[1], a[2], a[3], a[4], a[5]) end
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if a[1] then return f(a[1]) end
    return f()
end
local function strbuf(s)
    local p = malloc(#s + 8)
    write_string(p, s)
    return p
end

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

-- ------------------------------------------------------------------ resolve
local out = malloc(0x10)
local addr_of = {}
for _, nm in ipairs({ "sceKernelAllocateDirectMemory", "sceKernelMapDirectMemory",
                      "sceKernelGetDirectMemorySize", "sceKernelMapNamedDirectMemory" }) do
    write64(out, 0)
    local r = rawsys(0x24F, 0x2001, strbuf(nm), out)
    local a = read64(out)
    ev("dlsym", string.format(',"name":%q,"ret":%d,"addr":%s', nm, r, hx(a)))
    if r == 0 then addr_of[nm] = a end
end
if not addr_of["sceKernelMapDirectMemory"] then ev("no_map"); ev("done"); return end

if addr_of["sceKernelGetDirectMemorySize"] then
    local f = func_wrap(addr_of["sceKernelGetDirectMemorySize"])
    local ok, sz = pcall(f)
    ev("dmemsize", string.format(',"ok":%s,"size":%s', tostring(ok), hx(tonumber(sz) or 0)))
end

-- ------------------------------------------------------------- allocate
local phys = malloc(0x10)
write64(phys, 0)
local fa = func_wrap(addr_of["sceKernelAllocateDirectMemory"])
local rc = fa(0, 0x20000000, 0x10000, 0x4000, 0, phys)
ev("alloc", string.format(',"ret":%s,"phys":%s', hx(rc or 0), hx(read64(phys))))

-- ------------------------------------------------------------- map helper
local fm = func_wrap(addr_of["sceKernelMapDirectMemory"])
local function map(phys_addr)
    local ap = malloc(0x10)
    write64(ap, 0)
    local r = fm(ap, 0x4000, 3, 0, phys_addr, 0x4000)
    return r, read64(ap)
end

local rA, A = map(0x100000)
local rB, B = map(0x100000)
local rC, C = map(0x40000000)
local rD, D = map(0)
ev("maps", string.format(',"A":%s,"B":%s,"C":%s,"D":%s,"rA":%s,"rB":%s,"rC":%s,"rD":%s',
    hx(A), hx(B), hx(C), hx(D), hx(rA or 0), hx(rB or 0), hx(rC or 0), hx(rD or 0)))
if A == 0 or B == 0 then ev("map_fail"); ev("done"); return end

-- ------------------------------------------------- kernel-mediated access
local sv = malloc(8); memset(sv, 0, 8)
rawsys(0x87, 1, 1, 0, sv)
local rfd, wfd = read32(sv), read32(sv + 4)
local safe = malloc(0x100)

-- reads `n` bytes at addr through the kernel; returns hex string or nil
local function kread(addr, n)
    local w = rawsys(0x4, wfd, addr, n)
    if w ~= n then return nil, w end
    memset(safe, 0, 0x100)
    local r = rawsys(0x3, rfd, safe, n)
    if r ~= n then return nil, w * 1000 + r end
    local t = {}
    for i = 0, n - 1 do t[#t + 1] = string.format("%02x", read8(safe + i)) end
    return table.concat(t), n
end
-- writes `n` bytes of pattern into addr through the kernel
local function kwrite(addr, n, byte)
    memset(safe, byte, 0x100)
    local w = rawsys(0x4, wfd, safe, n)
    if w ~= n then return nil, w end
    local r = rawsys(0x3, rfd, addr, n)
    return r, w
end

local function probe(name, addr)
    local t, err = kread(addr, 32)
    ev(name, string.format(',"addr":%s,"hex":%q,"err":%d', hx(addr), t or "", err or 0))
end

probe("readA_before", A)
probe("readB_before", B)
probe("readC", C)
probe("readD", D)

-- alias test: push a pattern through the kernel into A, read it back from B
local wr = kwrite(A, 32, 0x5A)
ev("kwrite_A", string.format(',"ret":%s', hx(wr or -1)))
probe("readA_after", A)
probe("readB_after", B)

ev("done")

-- dmem2: is the physical address argument of sceKernelMapDirectMemory really
-- honoured?  Discriminators: out-of-range, unaligned, and absurd addresses.
-- All reads go through socket read/write (kernel copy), so bad mappings show
-- as EFAULT instead of a process kill.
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

local out = malloc(0x10)
write64(out, 0)
rawsys(0x24F, 0x2001, strbuf("sceKernelMapDirectMemory"), out)
local mapf = read64(out)
local out2 = malloc(0x10)
write64(out2, 0)
rawsys(0x24F, 0x2001, strbuf("sceKernelQueryMemoryProtection"), out2)
local qprot = read64(out2)
ev("resolved", string.format(',"map":%s,"qprot":%s', hx(mapf), hx(qprot)))
if mapf == 0 then ev("no_map"); ev("done"); return end

local fm = func_wrap(mapf)
local function map(phys_addr, len, prot)
    local ap = malloc(0x10)
    write64(ap, 0)
    local r = fm(ap, len or 0x4000, prot or 3, 0, phys_addr, 0x4000)
    return r, read64(ap)
end

local sv = malloc(8); memset(sv, 0, 8)
rawsys(0x87, 1, 1, 0, sv)
local rfd, wfd = read32(sv), read32(sv + 4)
local safe = malloc(0x200)
local function kread(addr, n)
    local w = rawsys(0x4, wfd, addr, n)
    if w ~= n then return nil, w end
    memset(safe, 0, 0x200)
    local r = rawsys(0x3, rfd, safe, n)
    if r ~= n then return nil, w * 1000 + r end
    local t = {}
    for i = 0, n - 1 do t[#t + 1] = string.format("%02x", read8(safe + i)) end
    return table.concat(t), n
end

local cases = {
    { "inrange_1m",  0x100000,           0x4000 },
    { "just_past",   0x120000000,        0x4000 },
    { "8gb",         0x200000000,        0x4000 },
    { "unaligned",   0x1234,             0x4000 },
    { "0xffffffff",  0xFFFFFFFF,         0x4000 },
    { "high_phys",   0x100000000,        0x4000 },
}
for _, c in ipairs(cases) do
    local r, a = map(c[2], c[3])
    local hex, err
    if r == 0 and a ~= 0 then hex, err = kread(a, 32) end
    ev(c[1], string.format(',"phys":%s,"ret":%s,"errno":%d,"addr":%s,"hex":%q,"rerr":%d',
        hx(c[2]), hx(r or 0), errno_now(), hx(a), hex or "", err or 0))
end

-- larger window at phys 0 and 0x100000 to look for signatures
local r0, a0 = map(0, 0x4000)
if r0 == 0 then
    for i = 0, 3 do
        local hex = kread(a0 + i * 0x100, 64)
        ev("p0_blk", string.format(',"off":%d,"hex":%q', i * 0x100, hex or ""))
    end
end
local r1, a1 = map(0x100000, 0x4000)
if r1 == 0 then
    for i = 0, 3 do
        local hex = kread(a1 + i * 0x100, 64)
        ev("p1m_blk", string.format(',"off":%d,"hex":%q', i * 0x100, hex or ""))
    end
end

ev("done")

-- dmem4: map the physical window in 64 MB steps and report which ranges are
-- mappable (ret 0) and what the first bytes look like.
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
local fm = func_wrap(read64(out))

local sv = malloc(8); memset(sv, 0, 8)
rawsys(0x87, 1, 1, 0, sv)
local rfd, wfd = read32(sv), read32(sv + 4)
local safe = malloc(0x100)
local function kread(addr, n)
    local w = rawsys(0x4, wfd, addr, n)
    if w ~= n then return nil end
    memset(safe, 0, 0x100)
    local r = rawsys(0x3, rfd, safe, n)
    if r ~= n then return nil end
    local t = {}
    for i = 0, n - 1 do t[#t + 1] = string.format("%02x", read8(safe + i)) end
    return table.concat(t)
end

local STEP = 0x4000000
local LAST = 0x120000000
for phys = 0, LAST - 1, STEP do
    local ap = malloc(0x10)
    write64(ap, 0)
    local r = fm(ap, 0x10000, 3, 0, phys, 0x10000)
    local a = read64(ap)
    local hex = ""
    if r == 0 and a ~= 0 then
        local t = kread(a, 8)
        hex = t or "?"
    end
    ev("blk", string.format(',"phys":%s,"ret":%s,"addr":%s,"b":%q',
        hx(phys), hx(r or 0), hx(a), hex))
end

ev("done")

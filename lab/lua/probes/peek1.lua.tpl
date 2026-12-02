-- peek1: dump the area around the only "SceKerne" hits (phys 0x1228A370)
-- to identify which module's name table that is.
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
    logline(string.format('{"probe":"p3","name":"peek","c":%q%s}', c, extra or ""))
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

local base = 0x12288000
local ap = malloc(0x10)
write64(ap, 0)
local r = fm(ap, 0x8000, 3, 0, base, 0x4000)
local va = read64(ap)
ev("map", string.format(',"phys":%s,"ret":%s,"va":%s', hx(base), hx(r or 0), hx(va)))
if r ~= 0 or va == 0 then ev("done"); return end

local sv = malloc(8); memset(sv, 0, 8)
rawsys(0x87, 1, 1, 0, sv)
local rfd, wfd = read32(sv), read32(sv + 4)
local safe = malloc(0x120)
local function kread(addr, n)
    local w = rawsys(0x4, wfd, addr, n)
    if w ~= n then return nil end
    memset(safe, 0, 0x120)
    local rr = rawsys(0x3, rfd, safe, n)
    if rr ~= n then return nil end
    return safe
end

-- ascii dump of 0x400 bytes starting at the hit area
local off = 0x2370
for i = 0, 7 do
    local p = kread(va + off + i * 0x80, 0x80)
    if p then
        local asc = {}
        for j = 0, 0x7F do
            local c = read8(p + j)
            asc[#asc + 1] = (c >= 32 and c < 127) and string.char(c) or "."
        end
        local t = table.concat(asc)
        -- only log lines that look like text
        local printable = 0
        for j = 1, #t do if t:sub(j, j) ~= "." then printable = printable + 1 end end
        if printable > 16 then
            ev("ascii", string.format(',"off":%s,"s":%q', hx(off + i * 0x80), t))
        end
    end
end
ev("done")

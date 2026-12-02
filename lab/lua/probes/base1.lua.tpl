-- base1: what is EBOOT_BASE exactly?  Dump the first bytes, the RET gadget
-- offset (0x72), and the GOT slot the loader reads at +0x3A19C0.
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
    logline(string.format('{"probe":"p3","name":"base","c":%q%s}', c, extra or ""))
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end
local function rawsys(n, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    local a = { ... }
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if a[1] then return f(a[1]) end
    return f()
end

ev("boot", string.format(',"eboot":%s', hx(EBOOT_BASE)))
local base = EBOOT_BASE

-- mapping info
local out = malloc(0x40)
memset(out, 0, 0x40)
local r = rawsys(0x223, base, out)
if r == 0 then
    ev("map", string.format(',"start":%s,"end":%s,"prot":%d',
        hx(read64(out)), hx(read64(out + 8)), read32(out + 16) & 0xFF))
else
    ev("map_fail", string.format(',"ret":%d', r))
end

-- hexdump helper (8-byte reads)
local function dump(tag, addr, n)
    local t = {}
    local i = 0
    while i < n do
        t[#t + 1] = string.format("%016X", read64(addr + i))
        i = i + 8
    end
    ev(tag, string.format(',"addr":%s,"q":["%s"]', hx(addr), table.concat(t, ",")))
end

dump("at_base", base, 0x40)
dump("at_gadget", base + 0x60, 0x30)
dump("at_got", base + 0x3A19C0, 0x20)
dump("at_thread", base + 0x3A1A38, 0x10)

ev("done")

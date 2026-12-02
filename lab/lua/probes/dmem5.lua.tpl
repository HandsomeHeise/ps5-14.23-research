-- dmem5: full accessibility map of the physical window, 4 MB resolution,
-- 16 KB mappings.  Prints run-length ranges so the output stays small.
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

local LIMIT = 0x120000000
local STEP = 0x400000
local run_start, run_ok = 0, nil

local function close_run(up_to)
    if run_ok ~= nil then
        ev("range", string.format(',"start":%s,"end":%s,"ok":%s',
            hx(run_start), hx(up_to), tostring(run_ok)))
    end
end

for phys = 0, LIMIT - 1, STEP do
    local ap = malloc(0x10)
    write64(ap, 0)
    local r = fm(ap, 0x4000, 3, 0, phys, 0x4000)
    local ok = (r == 0)
    if run_ok == nil then
        run_ok = ok
        run_start = phys
    elseif ok ~= run_ok then
        close_run(phys)
        run_ok = ok
        run_start = phys
    end
end
close_run(LIMIT)

ev("done")

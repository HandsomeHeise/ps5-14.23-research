-- probe2: high-value Sony getters with the correct numbers.
--   0x250 dynlib_get_list(list, max, &count)
--   0x251 dynlib_get_info(handle, info)
--   0x260 dynlib_get_info_ex
--   0x1B0 thr_self()           0x27A thr_get_ucontext(tid, uc)
--   0x26F get_gpo()            0x272 opmc_get_hw(buf)
--   0x249 is_in_sandbox()      0x25E is_development_mode()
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
    logline(string.format('{"probe":"p3","name":"p2","c":%q%s}', c, extra or ""))
end
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
local function rawsys(n, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    local a = { ... }
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if a[1] then return f(a[1]) end
    return f()
end
local function qdump(tag, base, n)
    local t = {}
    for i = 0, n - 1 do t[#t + 1] = string.format("%016X", read64(base + i * 8)) end
    ev(tag, string.format(',"q":["%s"]', table.concat(t, ",")))
end
local function asciiz(base, max)
    local s = ""
    for i = 0, max - 1 do
        local c = read8(base + i)
        if c == 0 then break end
        s = s .. (c >= 32 and c < 127 and string.char(c) or ".")
    end
    return s
end

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

local list = malloc(0x1000)
local cnt = malloc(8)
memset(list, 0xCC, 0x1000)
write64(cnt, 0)
local r = rawsys(0x250, list, 0x400, cnt)
local n = read32(cnt)
ev("dl_list", string.format(',"ret":%d,"errno":%d,"count":%d', r, errno_now(), n))
if n > 48 then n = 48 end
for i = 0, n - 1 do
    ev("id", string.format(',"i":%d,"h":%s', i, string.format('"0x%X"', read32(list + i * 4))))
end

local info = malloc(0x400)
if n > 0 then
    for i = 0, math.min(n, 4) - 1 do
        local h = read32(list + i * 4)
        memset(info, 0xCC, 0x400)
        local ri = rawsys(0x251, h, info)
        ev("info", string.format(',"i":%d,"h":"0x%X","ret":%d,"errno":%d,"name":%q',
            i, h, ri, errno_now(), asciiz(info, 64)))
        if ri == 0 then
            qdump("info_q" .. i, info, 12)
        end
    end
end

ev("sandbox", string.format(',"ret":%d', rawsys(0x249)))
ev("devmode", string.format(',"ret":%d', rawsys(0x25E)))
ev("gpo", string.format(',"ret":%d', rawsys(0x26F)))

local uc = malloc(0x200)
local tid = rawsys(0x1B0)
ev("thr_self", string.format(',"tid":%d', tid))
memset(uc, 0xCC, 0x200)
local ru = rawsys(0x27A, tid, uc)
ev("uc_self", string.format(',"ret":%d,"errno":%d', ru, errno_now()))
if ru == 0 then qdump("uc_self_q", uc, 16) end
memset(uc, 0xCC, 0x200)
local ru2 = rawsys(0x27A, 1, uc)
ev("uc_tid1", string.format(',"ret":%d,"errno":%d', ru2, errno_now()))
if ru2 == 0 then qdump("uc_tid1_q", uc, 16) end

local pmc = malloc(0x100)
memset(pmc, 0xCC, 0x100)
local rp = rawsys(0x272, pmc)
ev("opmc_get_hw", string.format(',"ret":%d,"errno":%d', rp, errno_now()))
if rp == 0 then qdump("opmc_q", pmc, 8) end

ev("done")

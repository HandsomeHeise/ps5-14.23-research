-- thr1: thread/ucontext surface with the correct argument shapes.
--   0x1B0 thr_self(long *tid)
--   0x27A thr_get_ucontext(tid, ucontext*)
--   0x278 thr_suspend_ucontext / 0x279 thr_resume_ucontext / 0x27B set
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
    logline(string.format('{"probe":"p3","name":"thr","c":%q%s}', c, extra or ""))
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

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

local tidb = malloc(0x10)
write64(tidb, 0)
local r = rawsys(0x1B0, tidb)
local tid = read64(tidb)
ev("thr_self", string.format(',"ret":%d,"errno":%d,"tid":%d', r, errno_now(), tid))

local uc = malloc(0x400)
memset(uc, 0xCC, 0x400)
local ru = rawsys(0x27A, tid, uc)
ev("uc_self", string.format(',"ret":%d,"errno":%d', ru, errno_now()))
if ru == 0 then qdump("uc_self_q", uc, 16) end

memset(uc, 0xCC, 0x400)
local ru2 = rawsys(0x27A, tid, uc, 0x400)
ev("uc_self_sz", string.format(',"ret":%d,"errno":%d', ru2, errno_now()))
if ru2 == 0 then qdump("uc_self_sz_q", uc, 16) end

for _, cand in ipairs({ 1, 2, 0, 0x7FFFFFFF }) do
    memset(uc, 0xCC, 0x400)
    local rr = rawsys(0x27A, cand, uc)
    ev("uc_tid", string.format(',"tid":%d,"ret":%d,"errno":%d,"first":%s',
        cand, rr, errno_now(), hx(read64(uc))))
end

-- suspend/resume of our own thread is deliberately NOT tested here: the Lua
-- payload runs on that thread, so it could never resume itself.
ev("done")

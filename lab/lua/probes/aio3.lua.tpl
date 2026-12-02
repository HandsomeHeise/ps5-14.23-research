-- aio3: per-id status for submit/poll/cancel/delete (the return value of the
-- aio syscalls is only the call status; the per-id SCE error is written to the
-- states array).  Goal: is a second delete of an already deleted request
-- rejected with ESRCH (0x80020003), or does it "succeed" again?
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
    logline(string.format('{"probe":"p3","name":"aio","c":%q%s}', c, extra or ""))
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end
local function rawsys(n, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    local a = { ... }
    if #a == 5 then return f(a[1], a[2], a[3], a[4], a[5]) end
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if a[1] then return f(a[1]) end
    return f()
end

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

local sv = malloc(8); memset(sv, 0, 8)
local r_sp = rawsys(0x87, 1, 1, 0, sv)
local rfd, wfd = read32(sv), read32(sv + 4)
ev("socketpair", string.format(',"ret":%d,"rfd":%d,"wfd":%d', r_sp, rfd, wfd))
if r_sp ~= 0 then ev("done"); return end

local req = malloc(0x40)
local ids = malloc(0x10)
local states = malloc(0x10)
local sink = malloc(0x40)
local one = malloc(8)
write8(one, 0x42)

local function submit(fd)
    memset(req, 0, 0x40)
    write32(req + 0x08, 1)
    write64(req + 0x10, sink)
    write32(req + 0x20, fd)
    memset(states, 0x77, 0x10)
    local r = rawsys(0x29D, 1, req, 1, 3, ids)
    return r, read32(ids)
end
local function op(name, n, count)
    memset(states, 0x77, 0x10)
    local r = rawsys(n, ids, count or 1, states)
    ev(name, string.format(',"ret":%d,"st":%s', r, hx(read32(states))))
    return r, read32(states)
end

-- ------------------------------------------------------------------ path A
-- submit, complete the read, poll, delete, delete again
local ra, ida = submit(rfd)
ev("A_submit", string.format(',"ret":%d,"id":%s', ra, hx(ida)))
op("A_poll_flight", 0x298)
rawsys(0x4, wfd, one, 1)
microsleep(30000)
op("A_poll_done", 0x298)
op("A_delete1", 0x296)
op("A_delete2", 0x296)
op("A_delete3", 0x296)
op("A_poll_after", 0x298)

-- ------------------------------------------------------------------ path B
-- submit, delete while in flight, poll, delete again
local rb, idb = submit(rfd)
ev("B_submit", string.format(',"ret":%d,"id":%s', rb, hx(idb)))
op("B_poll_flight", 0x298)
op("B_delete_flight", 0x296)
op("B_poll_after_delete", 0x298)
op("B_delete_again", 0x296)
op("B_poll_again", 0x298)

-- ------------------------------------------------------------------ path C
-- submit, cancel while in flight, delete, poll
local rc, idc = submit(rfd)
ev("C_submit", string.format(',"ret":%d,"id":%s', rc, hx(idc)))
op("C_poll_flight", 0x298)
op("C_cancel", 0x29A)
op("C_poll_after_cancel", 0x298)
op("C_delete", 0x296)
op("C_poll_after_delete", 0x298)

-- ------------------------------------------------------------------ path D
-- ids that never existed / zero / huge
write32(ids, 0)
op("D_zero_poll", 0x298)
op("D_zero_delete", 0x296)
write32(ids, 0xDEADBEEF)
op("D_bogus_poll", 0x298)
op("D_bogus_delete", 0x296)

rawsys(0x6, rfd)
rawsys(0x6, wfd)
ev("done")

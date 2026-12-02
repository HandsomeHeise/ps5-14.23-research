-- aio2: smoke test of the SceAIO family on 14.23, ABI taken from the
-- public Relapse exploit (SceKernelAioRWRequest: +0x08=1, +0x10=buf, +0x20=fd).
--   0x29D aio_submit_cmd(cmd, reqs, n, prio, ids)
--   0x298 aio_multi_poll(ids, n, states)
--   0x29A aio_multi_cancel(ids, n, states)
--   0x296 aio_multi_delete(ids, n, states)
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
    if #a == 5 then return f(a[1], a[2], a[3], a[4], a[5]) end
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if a[1] then return f(a[1]) end
    return f()
end

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

local sv = malloc(8)
memset(sv, 0, 8)
local r_sp = rawsys(0x87, 1, 1, 0, sv)
local rfd, wfd = read32(sv), read32(sv + 4)
ev("socketpair", string.format(',"ret":%d,"rfd":%d,"wfd":%d', r_sp, rfd, wfd))
if r_sp ~= 0 then ev("done"); return end

local req = malloc(0x40)
local ids = malloc(0x10)
local states = malloc(0x10)
local sink = malloc(0x40)

local function build_req(fd)
    memset(req, 0, 0x40)
    write32(req + 0x08, 1)
    write64(req + 0x10, sink)
    write32(req + 0x20, fd)
end
local function poll()
    memset(states, 0, 0x10)
    local r = rawsys(0x298, ids, 1, states)
    return r, read32(states)
end

-- ---------------------------------------------------------------- in flight
build_req(rfd)
write32(ids, 0)
ev("submit_pre")
local rs = rawsys(0x29D, 1, req, 1, 3, ids)
ev("submit", string.format(',"ret":%d,"errno":%d,"id":%s', rs, errno_now(), hx(read32(ids))))
local rp, st = poll()
ev("poll_flight", string.format(',"ret":%d,"state":%s', rp, hx(st)))

-- complete the read
local one = malloc(8)
write8(one, 0x41)
local rw = rawsys(0x4, wfd, one, 1)
microsleep(30000)
local rp2, st2 = poll()
ev("poll_done", string.format(',"wr":%d,"ret":%d,"state":%s', rw, rp2, hx(st2)))
ev("sink", string.format(',"v":"0x%X"', read8(sink)))

ev("delete_pre")
local rd = rawsys(0x296, ids, 1, states)
ev("delete", string.format(',"ret":%d,"errno":%d', rd, errno_now()))

-- ------------------------------------------------------- cancel mid-flight
build_req(rfd)
write32(ids, 0)
local rs2 = rawsys(0x29D, 1, req, 1, 3, ids)
local rp3, st3 = poll()
ev("submit2", string.format(',"ret":%d,"id":%s,"state":%s', rs2, hx(read32(ids)), hx(st3)))
ev("cancel_pre")
local rc = rawsys(0x29A, ids, 1, states)
ev("cancel", string.format(',"ret":%d,"errno":%d', rc, errno_now()))
local rp4, st4 = poll()
ev("poll_after_cancel", string.format(',"ret":%d,"state":%s', rp4, hx(st4)))
local rd2 = rawsys(0x296, ids, 1, states)
ev("delete2", string.format(',"ret":%d,"errno":%d', rd2, errno_now()))

-- stale delete / stale poll
ev("delete_stale_pre")
local rd3 = rawsys(0x296, ids, 1, states)
ev("delete_stale", string.format(',"ret":%d,"errno":%d', rd3, errno_now()))
local rp5, st5 = poll()
ev("poll_stale", string.format(',"ret":%d,"state":%s', rp5, hx(st5)))

rawsys(0x6, rfd)
rawsys(0x6, wfd)
ev("done")

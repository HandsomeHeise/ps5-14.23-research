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
local function step(tag, v)
    logline(string.format('{"probe":"p3","name":"kevent_smoke","step":%q,"ret":%q}', tag, tostring(v)))
end
local function rawsys(n, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    return f(...)
end

local KQUEUE, KEVENT = 0x16A, 0x16B

-- 1. socketpair AF_UNIX SOCK_STREAM
local sv = malloc(8)
local ok = pcall(syscall.socketpair, AF_UNIX, SOCK_STREAM, 0, sv)
step("socketpair", ok)
if ok then
    local fd0 = read32(sv)
    local fd1 = read32(sv + 4)
    step("fds", string.format("%d,%d", fd0, fd1))

    -- 2. kqueue
    local kq = rawsys(KQUEUE)
    step("kqueue", kq)
    if kq and kq >= 0 then
        -- 3. register EVFILT_READ on fd0
        local chg = malloc(0x20)
        memset(chg, 0, 0x20)
        write64(chg + 0x00, fd0)
        write16(chg + 0x08, 0xFFFF)   -- EVFILT_READ = -1
        write16(chg + 0x0A, 0x0005)   -- EV_ADD | EV_ENABLE
        write64(chg + 0x10, 0)
        write64(chg + 0x18, 0)
        local r2 = rawsys(KEVENT, kq, chg, 1, 0, 0, 0)
        step("kevent_add", r2)

        -- 4. write to fd1 to arm the event
        local wbuf = malloc(4)
        write32(wbuf, 0x41414141)
        local wr = syscall.write(fd1, wbuf, 4)
        step("write", wr)

        -- 5. poll with 1s timeout
        local ts = malloc(0x10)
        write64(ts, 1)
        write64(ts + 8, 0)
        local evl = malloc(0x20)
        memset(evl, 0, 0x20)
        local r3 = rawsys(KEVENT, kq, 0, 0, evl, 1, ts)
        step("kevent_poll", r3)
        if r3 and r3 > 0 then
            step("ev_ident", read64(evl))
            step("ev_filter", read16(evl + 8))
            step("ev_data", read64(evl + 0x10))
        end

        -- 6. close order fd0, fd1, kq
        step("close_fd0", syscall.close(fd0))
        step("close_fd1", syscall.close(fd1))
        step("close_kq", syscall.close(kq))
    end
end
logline('{"probe":"p3","name":"kevent_smoke","done":true}')

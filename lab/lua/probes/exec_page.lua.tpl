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
    if #a == 6 then return f(a[1], a[2], a[3], a[4], a[5], a[6]) end
    if #a == 5 then return f(a[1], a[2], a[3], a[4], a[5]) end
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if #a == 1 then return f(a[1]) end
    return f()
end
local function call(tag, n, ...)
    local r = rawsys(n, ...)
    local e = (r == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"exec_page","c":%q,"ret":%d,"errno":%d}', tag, r, e))
    return r
end
local function prot_of(addr)
    local out = malloc(0x40)
    memset(out, 0, 0x40)
    local r = rawsys(0x223, addr, out)
    if r ~= 0 then return -1, 0, 0 end
    return read32(out + 16), read64(out), read64(out + 8)
end

local page = malloc(0x2000) & 0xFFFFFFFFFFFFF000
local p0 = prot_of(page)
logline(string.format('{"probe":"p3","name":"exec_page","c":"before","page":"0x%X","prot":%d}', page, p0))

-- 1. mprotect(page, len, PROT_READ|WRITE|EXEC)
call("mprotect_rwx", 0x4A, page, 0x2000, 7)
local p1, s1, e1 = prot_of(page)
logline(string.format('{"probe":"p3","name":"exec_page","c":"after_mprotect","prot":%d,"start":"0x%X","end":"0x%X"}', p1, s1, e1))

-- 2. mprotect with only EXEC added (R|X)
call("mprotect_rx", 0x4A, page, 0x2000, 5)
local p2 = prot_of(page)
logline(string.format('{"probe":"p3","name":"exec_page","c":"after_mprotect_rx","prot":%d}', p2))

-- 3. anonymous mmap RWX: mmap(addr, len, prot, flags, fd, off)
--    MAP_PRIVATE=0x2, MAP_ANON=0x1000
local m1 = call("mmap_rwx", 0x1DD, 0, 0x10000, 7, 0x1002, -1, 0)
logline(string.format('{"probe":"p3","name":"exec_page","c":"mmap_rwx_addr","addr":"0x%X"}', m1))
if m1 and m1 ~= -1 then
    local pm = prot_of(m1)
    logline(string.format('{"probe":"p3","name":"exec_page","c":"mmap_rwx_prot","prot":%d}', pm))
end

-- 4. anonymous mmap RW then mprotect RX (classic W^X-respecting route)
local m2 = call("mmap_rw", 0x1DD, 0, 0x10000, 3, 0x1002, -1, 0)
logline(string.format('{"probe":"p3","name":"exec_page","c":"mmap_rw_addr","addr":"0x%X"}', m2))
if m2 and m2 ~= -1 then
    local pm2 = prot_of(m2)
    logline(string.format('{"probe":"p3","name":"exec_page","c":"mmap_rw_prot","prot":%d}', pm2))
    call("mmap_rw_then_mprotect_rx", 0x4A, m2, 0x10000, 5)
    local pm3 = prot_of(m2)
    logline(string.format('{"probe":"p3","name":"exec_page","c":"mmap_rw_after_rx","prot":%d}', pm3))
end

logline('{"probe":"p3","name":"exec_page","done":true}')

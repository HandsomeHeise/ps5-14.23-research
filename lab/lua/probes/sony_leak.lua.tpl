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
local function hexdump(base, n)
    local out = ""
    for i = 0, n - 1 do out = out .. string.format("%02x", read8(base + i)) end
    return out
end
local function asciiz(base, max)
    local s = ""
    for i = 0, max - 1 do
        local c = read8(base + i)
        if c == 0 then break end
        if c >= 32 and c < 127 then s = s .. string.char(c) else s = s .. "." end
    end
    return s
end

local function rawsys(n, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    return f(...)
end

-- dynlib_get_list(buf, count, &actual) -> 0 on success
local list = malloc(0x4000)
memset(list, 0, 0x4000)
local cnt = malloc(8)
write64(cnt, 0)

local r = rawsys(0x250, list, 0x1000, cnt)
logline(string.format('{"probe":"p3","name":"sony_leak","c":"dynlib_get_list","ret":%d,"errno":%d,"count":%d}',
    r, (r == -1) and errno_now() or -1, read64(cnt) & 0xFFFFFFFF))

local n = read64(cnt) & 0xFFFFFFFF
if n > 64 then n = 64 end

-- dynlib_get_info(handle, info*)
local info = malloc(0x1000)
local seen = {}
for i = 0, n - 1 do
    local h = read32(list + i * 4)
    memset(info, 0, 0x1000)
    local r2 = rawsys(0x251, h, info)
    local e2 = (r2 == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"sony_leak","c":"dynlib_get_info","h":%d,"ret":%d,"errno":%d,"name":%q}',
        h, r2, e2, asciiz(info, 64)))
    if r2 == 0 then
        -- log the first 0x40 bytes so we can map the struct layout
        logline(string.format('{"probe":"p3","name":"sony_leak","c":"info_raw","h":%d,"hex":%q}', h, hexdump(info, 0x40)))
        seen[#seen + 1] = h
    end
end

-- authinfo dump: get_authinfo(pid, buf, size)
local auth = malloc(0x100)
memset(auth, 0, 0x100)
local ra = rawsys(0x24B, 1, auth, 0x100)
logline(string.format('{"probe":"p3","name":"sony_leak","c":"get_authinfo","ret":%d,"errno":%d,"hex":%q}',
    ra, (ra == -1) and errno_now() or -1, hexdump(auth, 0x40)))

logline('{"probe":"p3","name":"sony_leak","done":true}')

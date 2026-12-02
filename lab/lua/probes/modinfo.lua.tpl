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
local function rawsys(n, a, b, c)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    return f(a, b, c)
end
local function log_call(tag, num, a, b, c)
    local r = rawsys(num, a, b, c)
    local e = (r == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"modinfo","c":"%s","ret":%d,"errno":%d}', tag, r, e))
    return r
end

local list = malloc(0x4000)
memset(list, 0, 0x4000)
local cnt = malloc(8)
write64(cnt, 0)
local r = rawsys(0x250, list, 0x1000, cnt)
local n = read64(cnt) & 0xFFFFFFFF
logline(string.format('{"probe":"p3","name":"modinfo","c":"list","ret":%d,"count":%d,"hex":%q}',
    r, n, hexdump(list, 0x40)))

local info = malloc(0x2000)

-- Probe a handful of handles with several calling conventions.
local handles = {}
for i = 0, math.min(n, 8) - 1 do handles[#handles + 1] = read32(list + i * 4) end

for i, h in ipairs(handles) do
    memset(info, 0, 0x2000)
    log_call("info_h_ptr", 0x251, h, info, 0)
    local nm = asciiz(info, 32)
    if nm ~= "" then logline(string.format('{"probe":"p3","name":"modinfo","c":"info_name","h":%d,"name":%q}', h, nm)) end

    memset(info, 0, 0x2000)
    log_call("info_h_ptr_sz", 0x251, h, info, 0x1000)
    nm = asciiz(info, 32)
    if nm ~= "" then logline(string.format('{"probe":"p3","name":"modinfo","c":"info_name2","h":%d,"name":%q}', h, nm)) end

    memset(info, 0, 0x2000)
    write64(info, 0x1000)      -- size-in-first-field convention
    log_call("info_h_sizefield", 0x251, h, info, 0)
    nm = asciiz(info, 32)
    if nm ~= "" then logline(string.format('{"probe":"p3","name":"modinfo","c":"info_name3","h":%d,"name":%q}', h, nm)) end

    memset(info, 0, 0x2000)
    log_call("info_ex", 0x260, h, info, 0)
    nm = asciiz(info, 32)
    if nm ~= "" then logline(string.format('{"probe":"p3","name":"modinfo","c":"info_ex_name","h":%d,"name":%q}', h, nm)) end
end

logline('{"probe":"p3","name":"modinfo","done":true}')

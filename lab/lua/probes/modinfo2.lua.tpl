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

local list = malloc(0x4000)
memset(list, 0, 0x4000)
local cnt = malloc(8)
write64(cnt, 0)
rawsys(0x250, list, 0x1000, cnt)
local n = read64(cnt) & 0xFFFFFFFF

local info = malloc(0x2000)
local sizes = {0x80, 0xC0, 0x100, 0x140, 0x180, 0x190, 0x1A0, 0x1A8, 0x1B0, 0x1B8,
               0x1C0, 0x1D0, 0x1E0, 0x200, 0x220, 0x240, 0x280, 0x300, 0x400, 0x620}

-- try a couple of handles, all candidate struct sizes
local picks = {}
for i = 0, math.min(n, 4) - 1 do picks[#picks + 1] = read32(list + i * 4) end

for _, h in ipairs(picks) do
    local found = -1
    for _, sz in ipairs(sizes) do
        memset(info, 0, 0x2000)
        write64(info, sz)
        local r = rawsys(0x251, h, info, 0)
        local e = (r == -1) and errno_now() or -1
        logline(string.format('{"probe":"p3","name":"modinfo2","c":"sz","h":%d,"sz":%d,"ret":%d,"errno":%d}',
            h, sz, r, e))
        if r == 0 then
            found = sz
            logline(string.format('{"probe":"p3","name":"modinfo2","c":"hit","h":%d,"sz":%d,"name":%q,"hex":%q}',
                h, sz, asciiz(info + 8, 64), hexdump(info, 0x80)))
            break
        end
    end
    if found == -1 then
        logline(string.format('{"probe":"p3","name":"modinfo2","c":"nohit","h":%d}', h))
    end
end

logline('{"probe":"p3","name":"modinfo2","done":true}')

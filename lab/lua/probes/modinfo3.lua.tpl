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
local function try(tag, num, a, b, c, info)
    memset(info, 0, 0x2000)
    local r = rawsys(num, a, b, c)
    local e = (r == -1) and errno_now() or -1
    local nm = ""
    if r == 0 then nm = asciiz(info, 64) .. "|" .. asciiz(info + 8, 64) end
    logline(string.format('{"probe":"p3","name":"modinfo3","c":"%s","a":%d,"b":%d,"c":%d,"ret":%d,"errno":%d,"name":%q}',
        tag, a, b, c, r, e, nm))
    if r == 0 then
        logline(string.format('{"probe":"p3","name":"modinfo3","c":"dump","tag":%q,"hex":%q}', tag, hexdump(info, 0x80)))
    end
    return r
end

local list = malloc(0x4000)
memset(list, 0, 0x4000)
local cnt = malloc(8)
write64(cnt, 0)
rawsys(0x250, list, 0x1000, cnt)
local n = read64(cnt) & 0xFFFFFFFF

local info = malloc(0x2000)
local SZ = 0x200

local hs = {read32(list + 4), read32(list + 8)}   -- skip entry 0, use 0x2001 and 2

for _, h in ipairs(hs) do
    -- 0x251 dynlib_get_info, 0x260 dynlib_get_info_ex
    try("g251_h_i_sz",  0x251, h, info, SZ, info)
    try("g251_h_sz_i",  0x251, h, SZ, info, info)
    try("g251_sz_h_i",  0x251, SZ, h, info, info)
    try("g260_h_i_sz",  0x260, h, info, SZ, info)
    try("g260_h_sz_i",  0x260, h, SZ, info, info)
    try("g260_sz_h_i",  0x260, SZ, h, info, info)
    try("g260_i_h_sz",  0x260, info, h, SZ, info)
end

logline('{"probe":"p3","name":"modinfo3","done":true}')

-- dyn2: dynlib_get_info with the size field set (the earlier EINVAL was
-- probably a struct-size check).
--   0x250 dynlib_get_list(list, max, &count)
--   0x251 dynlib_get_info(handle, info)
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
    logline(string.format('{"probe":"p3","name":"dyn","c":%q%s}', c, extra or ""))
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
local list = malloc(0x400)
local cnt = malloc(8)
write64(cnt, 0)
local rl = rawsys(0x250, list, 0x100, cnt)
local n = read32(cnt)
ev("list", string.format(',"ret":%d,"count":%d', rl, n))

local info = malloc(0x800)
local handles = { 0x2001, 0x2, 0x11, 0x13 }
for _, h in ipairs(handles) do
    for _, sz in ipairs({ 0x1B8, 0x200, 0x308, 0x800 }) do
        memset(info, 0, 0x800)
        write64(info, sz)
        local r = rawsys(0x251, h, info)
        if r == 0 then
            local t = {}
            for i = 0, 11 do t[#t + 1] = string.format("%016X", read64(info + i * 8)) end
            ev("info_ok", string.format(',"h":"0x%X","sz":"0x%X","name0":%q,"name8":%q,"q":["%s"]',
                h, sz, asciiz(info, 64), asciiz(info + 8, 64), table.concat(t, ",")))
            break
        else
            ev("info_err", string.format(',"h":"0x%X","sz":"0x%X","ret":%d,"errno":%d',
                h, sz, r, errno_now()))
        end
    end
end

ev("done")

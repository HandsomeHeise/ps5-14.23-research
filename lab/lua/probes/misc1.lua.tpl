-- misc1: dynlib_get_info with other argument shapes, and dlsym probes to find
-- the device modules (video/audio/gnm) among the 44 loaded modules.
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
    logline(string.format('{"probe":"p3","name":"misc","c":%q%s}', c, extra or ""))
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
local function strbuf(s)
    local p = malloc(#s + 8)
    write_string(p, s)
    return p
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
local info = malloc(0x800)
local out = malloc(0x10)

-- ------------------------------------------------------------------ ordering
for _, h in ipairs({ 0x2001, 0x2 }) do
    memset(info, 0, 0x800)
    write64(info, 0x1B8)
    local a = rawsys(0x251, info, h)
    ev("info_swapped", string.format(',"h":"0x%X","ret":%d,"errno":%d,"name":%q',
        h, a, errno_now(), asciiz(info + 8, 48)))
    memset(info, 0, 0x800)
    write64(info, 0x1B8)
    local b = rawsys(0x251, h, info, 0)
    ev("info3", string.format(',"h":"0x%X","ret":%d,"errno":%d', h, b, errno_now()))
end

-- --------------------------------------------------------------------- dlsym
local names = { "sceVideoOutOpen", "sceAudioOutOpen", "sceGnmSubmitCommandBuffers",
                "sceKernelMapDirectMemory", "scePadOpen", "sceSysmoduleLoadModule" }
local handles = { 0, 0x2001, 0x2, 0x11, 0x13, 0x14, 0x1E, 0x2D, 0x2E, 0x2F, 0x30,
                  0x31, 0x32, 0x33, 0x35, 0x38, 0x3B, 0x3C, 0x3D, 0x43, 0x45 }
for _, h in ipairs(handles) do
    for _, nm in ipairs(names) do
        write64(out, 0)
        local r = rawsys(0x24F, h, strbuf(nm), out)
        local a = read64(out)
        if r == 0 and a > 0x10000 then
            ev("dlsym_hit", string.format(',"h":%s,"name":%q,"addr":%s', hx(h), nm, hx(a)))
        end
    end
end

ev("done")

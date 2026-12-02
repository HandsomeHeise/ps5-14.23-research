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
local function rawsys(n, a, b, c, d)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    if d then return f(a, b, c, d) end
    if c then return f(a, b, c) end
    if b then return f(a, b) end
    if a then return f(a) end
    return f()
end
local function pre(tag)
    logline(string.format('{"probe":"p3","name":"evf","phase":"pre","c":%q}', tag))
end
local function post(tag, r)
    local e = (r == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"evf","phase":"post","c":%q,"ret":%d,"errno":%d}', tag, r, e))
    return r
end

local name = malloc(0x40)
memset(name, 0, 0x40)
local nstr = "p3evf"
for i = 1, #nstr do write8(name + i - 1, nstr:byte(i)) end
write8(name + #nstr, 0)

local hnd = malloc(8)
write64(hnd, 0)
local pat = malloc(8)
write64(pat, 0)

-- evf_create(const char *name, uint32_t attr, uint64_t initPattern, uint32_t *outHandle)
pre("evf_create")
post("evf_create", rawsys(0x21A, name, 0, 1, hnd))
local h = read32(hnd)
logline(string.format('{"probe":"p3","name":"evf","c":"handle","h":%d}', h))

pre("evf_open")
logline(string.format('{"probe":"p3","name":"evf","c":"open_ret","ret":%d,"errno":%d}',
    rawsys(0x21C, name, hnd), errno_now()))

pre("evf_trywait_1")
post("evf_trywait_1", rawsys(0x21F, h, 1, pat, 0))
logline(string.format('{"probe":"p3","name":"evf","c":"trywait_pat","pat":%d}', read64(pat)))

pre("evf_set_1")
post("evf_set_1", rawsys(0x220, h, 1))

pre("evf_trywait_2")
post("evf_trywait_2", rawsys(0x21F, h, 1, pat, 0))
logline(string.format('{"probe":"p3","name":"evf","c":"trywait2_pat","pat":%d}', read64(pat)))

pre("evf_clear_1")
post("evf_clear_1", rawsys(0x221, h, 1))

pre("evf_cancel")
post("evf_cancel", rawsys(0x222, h, 0, pat))

pre("evf_close")
post("evf_close", rawsys(0x21D, h))

pre("evf_delete")
post("evf_delete", rawsys(0x21B, h))

logline('{"probe":"p3","name":"evf","done":true}')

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
    logline(string.format('{"probe":"p3","name":"evf2","phase":"pre","c":%q}', tag))
end
local function post(tag, r)
    local e = (r == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"evf2","phase":"post","c":%q,"ret":%d,"errno":%d}', tag, r, e))
    return r
end

local name = malloc(0x40)
memset(name, 0, 0x40)
local ns = "p3evf2"
for i = 1, #ns do write8(name + i - 1, ns:byte(i)) end

local pat = malloc(8)
write64(pat, 0)

pre("create")
local h = post("create", rawsys(0x21A, name, 0, 1, pat))
logline(string.format('{"probe":"p3","name":"evf2","c":"handle","h":%d}', h))

if h and h > 0 then
    pre("open_by_name")
    post("open_by_name", rawsys(0x21C, name))

    pre("trywait_empty")
    post("trywait_empty", rawsys(0x21F, h, 1, pat, 0))
    logline(string.format('{"probe":"p3","name":"evf2","c":"pat_empty","pat":%d}', read64(pat)))

    pre("set")
    post("set", rawsys(0x220, h, 1))

    pre("trywait_set")
    post("trywait_set", rawsys(0x21F, h, 1, pat, 0))
    logline(string.format('{"probe":"p3","name":"evf2","c":"pat_set","pat":%d}', read64(pat)))

    pre("clear")
    post("clear", rawsys(0x221, h, 1))

    pre("trywait_cleared")
    post("trywait_cleared", rawsys(0x21F, h, 1, pat, 0))

    pre("cancel")
    post("cancel", rawsys(0x222, h, 0, pat))

    pre("close")
    post("close", rawsys(0x21D, h))

    pre("delete")
    post("delete", rawsys(0x21B, h))

    -- double-delete: classic UAF/double-free probe
    pre("delete_again")
    post("delete_again", rawsys(0x21B, h))

    pre("close_after_delete")
    post("close_after_delete", rawsys(0x21D, h))

    pre("set_after_delete")
    post("set_after_delete", rawsys(0x220, h, 1))
end

logline('{"probe":"p3","name":"evf2","done":true}')

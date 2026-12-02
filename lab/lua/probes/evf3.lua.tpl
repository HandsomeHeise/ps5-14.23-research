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
    logline(string.format('{"probe":"p3","name":"evf3","phase":"pre","c":%q}', tag))
end
local function post(tag, r)
    local e = (r == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"evf3","phase":"post","c":%q,"ret":%d,"errno":%d}', tag, r, e))
    return r
end

local name = malloc(0x40)
memset(name, 0, 0x40)
for i = 1, #"p3evf3" do write8(name + i - 1, ("p3evf3"):byte(i)) end

local pat = malloc(8)
write64(pat, 0)

pre("create")
local h = post("create", rawsys(0x21A, name, 0, 1, pat))
logline(string.format('{"probe":"p3","name":"evf3","c":"handle","h":%d}', h))

if h and h > 0 then
    post("set", rawsys(0x220, h, 1))

    -- signature candidates for evf_trywait(handle, pattern, mode, out)
    pre("tw_h_pat_mode_pat")
    post("tw_h_pat_mode_pat", rawsys(0x21F, h, 1, 0, pat))
    logline(string.format('{"probe":"p3","name":"evf3","c":"tw_a","pat":%d}', read64(pat)))

    write64(pat, 0)
    pre("tw_h_pat_pat_mode")
    post("tw_h_pat_pat_mode", rawsys(0x21F, h, 1, pat, 0))
    logline(string.format('{"probe":"p3","name":"evf3","c":"tw_b","pat":%d}', read64(pat)))

    write64(pat, 0)
    pre("tw_h_pat_pat")
    post("tw_h_pat_pat", rawsys(0x21F, h, 1, pat))
    logline(string.format('{"probe":"p3","name":"evf3","c":"tw_c","pat":%d}', read64(pat)))

    -- mode flags sweep with the winning-looking layout
    for mode = 0, 8 do
        write64(pat, 0)
        local tag = "mode_" .. tostring(mode)
        pre(tag)
        post(tag, rawsys(0x21F, h, 1, mode, pat))
        logline(string.format('{"probe":"p3","name":"evf3","c":"mode_pat","mode":%d,"pat":%d}', mode, read64(pat)))
    end

    pre("delete")
    post("delete", rawsys(0x21B, h))
end

logline('{"probe":"p3","name":"evf3","done":true}')

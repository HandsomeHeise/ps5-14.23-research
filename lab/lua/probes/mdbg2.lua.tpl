-- mdbg2: mdbg_service(0x259) op 0 succeeded and wrote one qword.  What is it?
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
    logline(string.format('{"probe":"p3","name":"mdbg","c":%q%s}', c, extra or ""))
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
local function dump(tag, base, n)
    local t = {}
    for i = 0, n - 1 do t[#t + 1] = string.format("%016X", read64(base + i * 8)) end
    ev(tag, string.format(',"q":["%s"]', table.concat(t, ",")))
end
local function ascii(base, n)
    local s = ""
    for i = 0, n - 1 do
        local c = read8(base + i)
        s = s .. (c >= 32 and c < 127 and string.char(c) or ".")
    end
    return s
end

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))
local buf = malloc(0x200)

memset(buf, 0xCC, 0x200)
local r = rawsys(0x259, 0, buf)
ev("op0", string.format(',"ret":%d,"errno":%d', r, errno_now()))
dump("op0_q", buf, 16)
ev("op0_ascii", string.format(',"s":%q', ascii(buf, 64)))

memset(buf, 0x00, 0x200)
local r2 = rawsys(0x259, 0, buf)
ev("op0_again", string.format(',"ret":%d', r2))
dump("op0_again_q", buf, 16)

-- does it accept a size argument?
memset(buf, 0xCC, 0x200)
local r3 = rawsys(0x259, 0, buf, 0x200)
ev("op0_size", string.format(',"ret":%d,"errno":%d', r3, errno_now()))
dump("op0_size_q", buf, 8)

-- unaligned buffer
memset(buf, 0xCC, 0x200)
local r4 = rawsys(0x259, 0, buf + 1)
ev("op0_unaligned", string.format(',"ret":%d,"errno":%d', r4, errno_now()))

-- NULL
local r5 = rawsys(0x259, 0, 0)
ev("op0_null", string.format(',"ret":%d,"errno":%d', r5, errno_now()))

ev("done")

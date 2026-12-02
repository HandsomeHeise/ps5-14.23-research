-- aioleak1: is get_aio_debug_request_info (syscall 727 / 0x2D7) still
-- callable on 14.23?  Documented on PS5 >= 5.00 as a kernel info leak
-- (psdevwiki PS5 vulnerabilities).  Struct layout from the same write-up:
--   +0x00 u32 process_or_handle_id
--   +0x04 u32 unk
--   +0x08 u32 composed_id_maybe
--   +0x0C u32 unk
--   +0x10 ptr pOutBuf
--   +0x18 u32 max_count
--   +0x1C u32 unk
--   +0x20 ptr pOutCount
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
    logline(string.format('{"probe":"p3","name":"aio","c":%q%s}', c, extra or ""))
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end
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
    if #a == 1 then return f(a[1]) end
    return f()
end

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

local outbuf = malloc(0x200)
local outcnt = malloc(0x10)
local args = malloc(0x40)
memset(outbuf, 0xCC, 0x200)
memset(outcnt, 0, 0x10)
memset(args, 0, 0x40)
write64(args + 0x10, outbuf)
write32(args + 0x18, 16)
write64(args + 0x20, outcnt)

local function dump(tag)
    local t = {}
    for i = 0, 7 do t[#t + 1] = string.format("%08X", read32(outbuf + i * 4)) end
    ev(tag, string.format(',"count":%d,"buf":"%s"', read32(outcnt), table.concat(t, " ")))
end

-- own process id
write32(args + 0x00, syscall.getpid(0))
ev("call_self_pre")
local r = rawsys(0x2D7, args)
ev("call_self", string.format(',"ret":%d,"errno":%d', r, errno_now()))
dump("self_dump")

-- pid 1
write32(args + 0x00, 1)
ev("call_pid1_pre")
local r2 = rawsys(0x2D7, args)
ev("call_pid1", string.format(',"ret":%d,"errno":%d', r2, errno_now()))
dump("pid1_dump")

-- bogus id 0
write32(args + 0x00, 0)
local r3 = rawsys(0x2D7, args)
ev("call_zero", string.format(',"ret":%d,"errno":%d', r3, errno_now()))

ev("done")

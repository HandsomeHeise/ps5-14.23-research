-- mdbg1: enumerate mdbg_service (0x259) ops with a zeroed/0xCC buffer and
-- report return codes plus whether the buffer was written.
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

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))
local buf = malloc(0x100)

local function op(tag, opcode, argc)
    memset(buf, 0xCC, 0x100)
    local r
    if argc == 1 then r = rawsys(0x259, opcode)
    elseif argc == 2 then r = rawsys(0x259, opcode, 0)
    else r = rawsys(0x259, opcode, buf) end
    local nz = 0
    for i = 0, 15 do
        if read64(buf + i * 8) ~= 0xCCCCCCCCCCCCCCCC then nz = nz + 1 end
    end
    ev(tag, string.format(',"op":%d,"argc":%d,"ret":%d,"errno":%d,"nz":%d',
        opcode, argc, r, errno_now(), nz))
end

for o = 0, 15 do
    op("a1", o, 1)
    op("a2", o, 2)
    op("a3", o, 3)
end

ev("done")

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

-- Single-syscall probe. MODE selects the argument pattern. A "pre" line is
-- emitted BEFORE the call so that a panic still identifies the invocation.
local NUM = ${NUM}
local MODE = ${MODE}

local buf = malloc(0x4000)
memset(buf, 0, 0x4000)
local ptr = malloc(0x40)
memset(ptr, 0, 0x40)

logline(string.format('{"probe":"p3","name":"call1","phase":"pre","num":%d,"mode":%d}', NUM, MODE))

local f = func_wrap_with_rax(syscall.syscall_address, NUM)
local ok, ret
if MODE == 0 then
    ok, ret = pcall(f)
elseif MODE == 1 then
    ok, ret = pcall(f, buf, 0x100)
elseif MODE == 2 then
    ok, ret = pcall(f, buf, 0x1000)
elseif MODE == 3 then
    ok, ret = pcall(f, 0, buf, 0x100)
elseif MODE == 4 then
    ok, ret = pcall(f, 1, buf, 0x100)
elseif MODE == 5 then
    ok, ret = pcall(f, 0)
elseif MODE == 6 then
    ok, ret = pcall(f, buf)
elseif MODE == 7 then
    ok, ret = pcall(f, buf, ptr)
elseif MODE == 8 then
    ok, ret = pcall(f, buf, 0x100, ptr)
elseif MODE == 9 then
    ok, ret = pcall(f, 0, 0, 0, 0, buf)
else
    ok, ret = pcall(f, buf, 0x100, 0, 0)
end

if ok then
    local e = (ret == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"call1","phase":"post","num":%d,"mode":%d,"ret":%q,"errno":%d}', NUM, MODE, tostring(ret), e))
else
    logline(string.format('{"probe":"p3","name":"call1","phase":"luaerr","num":%d,"mode":%d,"err":%q}', NUM, MODE, tostring(ret)))
end
logline('{"probe":"p3","name":"call1","done":true}')

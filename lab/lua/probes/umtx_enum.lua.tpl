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

local UMTX = 0x1C6
local obj = malloc(8)
memset(obj, 0, 8)
-- timeout struct for WAIT-class ops (avoid indefinite block)
local ts = malloc(0x10)
write64(ts, 1)      -- tv_sec = 1
write64(ts + 8, 0)  -- tv_nsec = 0

for op = 0, 31 do
    local f = func_wrap_with_rax(syscall.syscall_address, UMTX)
    local ok, ret = pcall(f, obj, op, 0, ts, 0)   -- obj, op, val, uaddr=timeout, uaddr2
    if ok then
        local errno = -1
        if ret == -1 then
            pcall(function()
                local e = read64(libc_error())
                if e > 0 and e < 4096 then errno = e end
            end)
        end
        logline(string.format('{"probe":"p3","name":"umtx_enum","op":%d,"ret":%d,"errno":%d}', op, ret, errno))
    else
        logline(string.format('{"probe":"p3","name":"umtx_enum","op":%d,"err":%q}', op, tostring(ret)))
    end
end
logline('{"probe":"p3","name":"umtx_enum","done":true}')

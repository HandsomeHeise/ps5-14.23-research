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

local MT = 0x17B
local page = malloc(0x4000)
memset(page, 0x41, 0x4000)

for t = 0, 7 do
    local f = func_wrap_with_rax(syscall.syscall_address, MT)
    local ok3, r3 = pcall(f, page, 0x4000, t)
    local s3 = ok3 and tostring(r3) or ("err:" .. tostring(r3))
    local ok4, r4 = pcall(f, page, 0x4000, t, 0)
    local s4 = ok4 and tostring(r4) or ("err:" .. tostring(r4))
    logline(string.format('{"probe":"p3","name":"mtypeprobe","type":%d,"ret3":%q,"ret4":%q}', t, s3, s4))
end
logline('{"probe":"p3","name":"mtypeprobe","done":true}')

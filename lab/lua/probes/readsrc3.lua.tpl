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
local function sendline(s)
    pcall(syscall.sendto, log_sock, s .. "\n", #s + 1, 0, log_addr, 16)
end
local function hex(s)
    local t = {}
    for i = 1, #s do t[i] = string.format("%02x", s:byte(i)) end
    return table.concat(t)
end
local function dumpfile(path, maxlen)
    local ok, src = pcall(file_read, path)
    if not ok or type(src) ~= "string" then
        sendline(string.format('{"probe":"p3","name":"src","c":"read_fail","path":%q}', path))
        return
    end
    local n = #src
    sendline(string.format('{"probe":"p3","name":"src","c":"size","path":%q,"n":%d}', path, n))
    local lim = math.min(n, maxlen)
    local CH = 192
    local off = 0
    while off < lim do
        local chunk = src:sub(off + 1, math.min(off + CH, lim))
        sendline(string.format('{"probe":"p3","name":"src","c":"chunk","path":%q,"off":%d,"len":%d,"hex":"%s"}',
            path, off, #chunk, hex(chunk)))
        off = off + CH
    end
    sendline(string.format('{"probe":"p3","name":"src","c":"chunk_end","path":%q,"off":%d}', path, off))
end

for _, f in ipairs({"jit/jit_rop.lua", "jit/jit_func.lua", "jit/jit_memory.lua",
                    "jit/jit_syscall.lua", "jit/jit_misc.lua", "jit/jit_native.lua",
                    "jit/jit_base.lua"}) do
    dumpfile("/savedata0/lua/" .. f, 40960)
end

-- what is the live state after a successful boot-time jit_init?
local function numv(k)
    local v = _G[k]
    if type(v) == "number" then
        sendline(string.format('{"probe":"p3","name":"src","c":"live","k":%q,"v":"0x%X"}', k, v))
    else
        sendline(string.format('{"probe":"p3","name":"src","c":"live","k":%q,"t":%q}', k, type(v)))
    end
end
for _, k in ipairs({"JIT_BASE", "BRIDGE_BASE", "SCRATCH_BASE", "DOOR3_SHM", "DOOR4_SHM",
                    "OOB_ARRAY_POINTER", "OOB_ARRAY_INDEX", "OOB_ARRAY_BASE",
                    "OOB_SCRATCH_BASE", "JIT_STRING_SCRATCH", "SHELLCODE_BASE",
                    "SHELLCODE_SCRATCH", "EE_PROG_BASE", "IPU_PROG_BASE",
                    "IOP_PROG_BASE", "VU0_PROG_BASE", "VU1_PROG_BASE",
                    "NEW_MAIN_SOCK", "NEW_JIT_SOCK", "ORG_MAIN_SOCK", "ORG_JIT_SOCK",
                    "smsg_msg", "smsg_iov", "smsg_control", "smsg_data"}) do
    numv(k)
end
sendline('{"probe":"p3","name":"src","c":"done"}')

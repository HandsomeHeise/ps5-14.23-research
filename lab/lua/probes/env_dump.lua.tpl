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

-- 1. top-level globals: name + type
local seen = 0
for k, v in pairs(_G) do
    local t = type(v)
    logline(string.format('{"probe":"p3","name":"env_dump","c":"global","k":%q,"t":%q}', tostring(k), t))
    seen = seen + 1
    if seen > 220 then break end
end

-- 2. the syscall table: keys and types (this is where helpers live)
if type(syscall) == "table" then
    local n = 0
    for k, v in pairs(syscall) do
        logline(string.format('{"probe":"p3","name":"env_dump","c":"syscall_tbl","k":%q,"t":%q,"v":%q}',
            tostring(k), type(v), tostring(v)))
        n = n + 1
        if n > 120 then break end
    end
end

-- 3. look for known-ish native helpers by name
local want = {"func_wrap", "func_wrap_with_rax", "create_thread", "thread", "jit",
              "execute", "call", "call_native", "mmap", "mprotect", "load", "elf",
              "read8", "read32", "read64", "write8", "malloc", "free", "memcpy",
              "libc_error", "syscall_address", "base", "libkernel"}
for _, name in ipairs(want) do
    local v = _G[name]
    logline(string.format('{"probe":"p3","name":"env_dump","c":"want","k":%q,"t":%q,"v":%q}',
        name, type(v), tostring(v)))
end

logline('{"probe":"p3","name":"env_dump","done":true}')

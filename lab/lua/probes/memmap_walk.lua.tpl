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
local function rawsys(n, a, b)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    if b then return f(a, b) end
    if a then return f(a) end
    return f()
end

local out = malloc(0x40)
local anchor = malloc(0x100)              -- definitely mapped
local base = anchor & 0xFFFFFFFFFFFFF000

local function probe(addr)
    memset(out, 0, 0x40)
    local r = rawsys(0x223, addr, out)
    if r ~= 0 then return nil, errno_now() end
    return { s = read64(out), e = read64(out + 8), prot = read32(out + 16) }, 0
end

local function emit(dir, m)
    logline(string.format('{"probe":"p3","name":"memmap","c":"map","dir":%q,"start":"0x%X","end":"0x%X","size":"0x%X","prot":%d}',
        dir, m.s, m.e, m.e - m.s, m.prot))
end

-- ---- walk DOWN from the anchor -------------------------------------------
local addr = base
local misses = 0
for i = 0, 63 do
    local m, e = probe(addr)
    if m then
        emit("down", m)
        if m.s == 0 or m.s >= addr then break end
        addr = m.s - 0x1000
        misses = 0
    else
        misses = misses + 1
        if misses > 6 then break end
        addr = addr - 0x10000
    end
end

-- ---- walk UP from the anchor ---------------------------------------------
local m0 = probe(base)
addr = m0 and m0.e or (base + 0x1000)
misses = 0
for i = 0, 95 do
    local m, e = probe(addr)
    if m then
        emit("up", m)
        if m.e <= addr then break end
        addr = m.e
        misses = 0
    else
        misses = misses + 1
        if misses > 12 then break end
        addr = addr + 0x10000
    end
end

logline(string.format('{"probe":"p3","name":"memmap","c":"anchor","base":"0x%X"}', base))
logline('{"probe":"p3","name":"memmap","done":true}')

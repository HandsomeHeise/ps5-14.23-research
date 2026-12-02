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
local function hexdump(base, n)
    local out = ""
    for i = 0, n - 1 do out = out .. string.format("%02x", read8(base + i)) end
    return out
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
    logline(string.format('{"probe":"p3","name":"mem_probe","phase":"pre","c":%q}', tag))
end
local function post(tag, r)
    local e = (r == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"mem_probe","phase":"post","c":%q,"ret":%d,"errno":%d}', tag, r, e))
    return r
end

local src = malloc(0x100)
local dst = malloc(0x100)
memset(src, 0x41, 0x100)
memset(dst, 0x00, 0x100)

-- ==========================================================================
-- 1. test_debug_rwmem (0x26B): the potential jackpot. Try both directions and
--    check whether the destination actually changed (memcmp by hand).
-- ==========================================================================
pre("rwmem_A_dst_dst_src_16")
local r = post("rwmem_A_dst_dst_src_16", rawsys(0x26B, dst, src, 16))
local copied = 0
for i = 0, 15 do if read8(dst + i) == 0x41 then copied = copied + 1 end end
logline(string.format('{"probe":"p3","name":"mem_probe","c":"rwmem_A_check","copied":%d,"dst":%q}', copied, hexdump(dst, 16)))

memset(dst, 0, 0x100)
pre("rwmem_B_src_dst_16")
post("rwmem_B_src_dst_16", rawsys(0x26B, src, dst, 16))
copied = 0
for i = 0, 15 do if read8(src + i) == 0x00 then copied = copied + 1 end end
logline(string.format('{"probe":"p3","name":"mem_probe","c":"rwmem_B_check","zeroed":%d,"src":%q}', copied, hexdump(src, 16)))

memset(src, 0x41, 0x100)
pre("rwmem_C_dst_src_8")
post("rwmem_C_dst_src_8", rawsys(0x26B, dst, src, 8))
logline(string.format('{"probe":"p3","name":"mem_probe","c":"rwmem_C_check","dst":%q}', hexdump(dst, 16)))

-- ==========================================================================
-- 2. query_memory_protection (0x223) and virtual_query (0x23C): info leaks.
-- ==========================================================================
pre("qmp_addr_buf")
post("qmp_addr_buf", rawsys(0x223, src, dst))
logline(string.format('{"probe":"p3","name":"mem_probe","c":"qmp_dump","hex":%q}', hexdump(dst, 0x20)))

pre("vquery_addr_buf")
post("vquery_addr_buf", rawsys(0x23C, src, dst))
logline(string.format('{"probe":"p3","name":"mem_probe","c":"vq_dump","hex":%q}', hexdump(dst, 0x20)))

pre("vquery_all_buf_len")
post("vquery_all_buf_len", rawsys(0x2A2, dst, 0x100))
logline(string.format('{"probe":"p3","name":"mem_probe","c":"vqall_dump","hex":%q}', hexdump(dst, 0x20)))

-- ==========================================================================
-- 3. mdbg_service (0x259) and mdbg_call (0x23D): debugger multiplexors.
-- ==========================================================================
pre("mdbg_service_0")
post("mdbg_service_0", rawsys(0x259, 0, dst, 16))

pre("mdbg_service_1")
post("mdbg_service_1", rawsys(0x259, 1, dst, 16))

for op = 0, 3 do
    pre("mdbg_call_" .. tostring(op))
    local rr = rawsys(0x23D, op, dst, 16)
    post("mdbg_call_" .. tostring(op), rr)
end

-- ==========================================================================
-- 4. dmem_container (0x24A) and mmap_dmem (0x274) presence only.
-- ==========================================================================
pre("dmem_container_0")
post("dmem_container_0", rawsys(0x24A, 0, dst, 16))

pre("mmap_dmem_probe")
post("mmap_dmem_probe", rawsys(0x274, 0x1000, 0, 0))

logline('{"probe":"p3","name":"mem_probe","done":true}')

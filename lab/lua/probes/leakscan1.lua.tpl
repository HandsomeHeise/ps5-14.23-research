-- leakscan1: feed every reachable buffer-returning syscall a 0xCC-filled
-- buffer and look for (a) bytes the kernel did not write, (b) kernel-looking
-- pointers (0xFFFF8.../0xFFFFFFFF8...).  Pure userland, no crash expected.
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
    logline(string.format('{"probe":"p3","name":"leak","c":%q%s}', c, extra or ""))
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
    if #a == 5 then return f(a[1], a[2], a[3], a[4], a[5]) end
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if a[1] then return f(a[1]) end
    return f()
end

local BUF = 0x100
local buf = malloc(BUF)

local function fill(pattern)
    memset(buf, pattern, BUF)
end

-- dump up to 8 qwords, flag kernel pointers and untouched 0xCC bytes
local function snap(tag, ret)
    local out = {}
    local nz = 0
    for i = 0, 7 do
        local v = read64(buf + i * 8)
        out[#out + 1] = string.format("%016X", v)
        if v ~= 0xCCCCCCCCCCCCCCCC then nz = nz + 1 end
    end
    ev(tag, string.format(',"ret":%d,"errno":%d,"nz":%d,"q":["%s"]',
        ret, errno_now(), nz, table.concat(out, ",")))
end

local tests = {
    { "dl_get_list",      0x217 },
    { "dl_get_info",      0x218 },
    { "dl_get_metadata",  0x25C },
    { "dynlib_get_info2", 0x2CD },
    { "query_memprot",    0x223 },
    { "virtual_query",    0x23C },
    { "virtual_query_all",0x2A2 },
    { "get_authinfo",     0x24B },
    { "is_in_sandbox",    0x249 },
    { "vm_map_timestamp", 0x270 },
    { "self_auth_info",   0x25F },
    { "proc_type_info",   0x264 },
    { "paging_threads",   0x263 },
    { "map_statistics",   0x282 },
    { "kernel_mem_stats", 0x286 },
    { "ipmimgr_call",     0x26E },
}

for _, t in ipairs(tests) do
    local name, num = t[1], t[2]
    fill(0xCC)
    local r1 = rawsys(num, buf)
    snap(name .. "_1", r1)
    fill(0xCC)
    local r2 = rawsys(num, buf, BUF)
    snap(name .. "_2", r2)
    fill(0xCC)
    local r3 = rawsys(num, buf, BUF, buf + 0x80)
    snap(name .. "_3", r3)
end

ev("done")

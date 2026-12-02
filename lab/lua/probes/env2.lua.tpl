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
    logline(string.format('{"probe":"p3","name":"env2","c":%q%s}', c, extra or ""))
end
local function num(k)
    local v = _G[k]
    if type(v) == "number" then
        ev(k, string.format(',"v":"0x%X","dec":%d', v, v))
    else
        ev(k, string.format(',"v":%q', tostring(v)))
    end
end

-- ---------------------------------------------------------------- constants
for _, k in ipairs({"JIT_BASE","SHELLCODE_BASE","SHELLCODE_SCRATCH","PROT_EXEC",
                    "PROT_RWX","PROT_READ","PAGE_SIZE","PHYS_PAGE_SIZE",
                    "JIT_LIBKERNEL_BASE","LIBKERNEL_BASE","LIBC_BASE","EBOOT_BASE",
                    "BRIDGE_BASE","BRIDGE_BASE_SIZE","LUA_STATE","FAKE_RSP",
                    "OOB_ARRAY_POINTER","OOB_ARRAY_INDEX","THREAD_HANDLE_GS",
                    "THREAD_HANDLE_RUNTIME_BRIDGE","MAP_SHARED","MAP_PRIVATE",
                    "MAP_ANONYMOUS","MAP_FIXED","SHELLCODE_BASE"}) do
    num(k)
end

-- ------------------------------------------------------------------- tables
local function dump_tbl(name, t, cap)
    if type(t) ~= "table" then
        ev("tbl_" .. name, string.format(',"t":%q', type(t)))
        return
    end
    local n = 0
    for k, v in pairs(t) do
        logline(string.format('{"probe":"p3","name":"env2","c":"tbl","tbl":%q,"k":%q,"t":%q,"v":%q}',
            name, tostring(k), type(v), tostring(v)))
        n = n + 1
        if n >= cap then
            ev("tbl_cap_" .. name, string.format(',"n":%d', n))
            break
        end
    end
    ev("tbl_end_" .. name, string.format(',"n":%d', n))
end

dump_tbl("DLSYM_OFFSETS", DLSYM_OFFSETS, 90)
dump_tbl("LIBC_OFFSETS", LIBC_OFFSETS, 90)
dump_tbl("EBOOT_OFFSETS", EBOOT_OFFSETS, 40)
dump_tbl("ADDROF_TABLE", ADDROF_TABLE, 40)
dump_tbl("WRITE_TABLE", WRITE_TABLE, 40)
dump_tbl("JIT_ROP", JIT_ROP, 40)

-- ------------------------------------------------------------- jit helpers
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
local function rawsys(n, a, b, c, d, e, g)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    if g then return f(a, b, c, d, e, g) end
    if e then return f(a, b, c, d, e) end
    if d then return f(a, b, c, d) end
    if c then return f(a, b, c) end
    if b then return f(a, b) end
    if a then return f(a) end
    return f()
end
local function prot_of(addr)
    local out = malloc(0x40)
    memset(out, 0, 0x40)
    local r = rawsys(0x223, addr, out)
    if r ~= 0 then return -1 end
    return read32(out + 16)
end

local ok, r = pcall(jit_init)
ev("jit_init", string.format(',"ok":%s,"ret":%q', tostring(ok), tostring(r)))

local p = nil
ok, r = pcall(function() p = jit_malloc(0x1000) end)
ev("jit_malloc", string.format(',"ok":%s,"ret":%q,"p":"0x%X"', tostring(ok), tostring(r), tonumber(p) or 0))
if type(p) == "number" and p > 0 then
    ev("jit_malloc_prot", string.format(',"prot":%d', prot_of(p)))

    -- x86-64: mov eax, 0x1337 ; ret
    write8(p + 0, 0xB8)
    write8(p + 1, 0x37)
    write8(p + 2, 0x13)
    write8(p + 3, 0x00)
    write8(p + 4, 0x00)
    write8(p + 5, 0xC3)

    local ok2, res = pcall(function()
        local fn = func_wrap(p)
        return fn()
    end)
    ev("jit_call_shellcode", string.format(',"ok":%s,"ret":%q', tostring(ok2), tostring(res)))
end

-- raw jitshm: try the PS4 layout, all buffers valid
local size = 0x10000
local fdp = malloc(8)
write32(fdp, -2)
ev("pre_jitshm_create")
local fd = rawsys(0x215, 0, size, 3, fdp)
ev("jitshm_create", string.format(',"ret":%d,"errno":%d,"fdw":%d',
    fd, errno_now(), read32(fdp)))

local fd2 = read32(fdp)
if fd2 >= 0 and fd2 < 65536 and fd2 ~= 0 then
    local ap = malloc(8)
    write32(ap, -2)
    local alias = rawsys(0x216, fd2, 5, ap)
    ev("jitshm_alias", string.format(',"ret":%d,"errno":%d,"aliasw":%d',
        alias, errno_now(), read32(ap)))
end

-- mmap the jitshm fd (rw) and check protection
if fd2 >= 0 and fd2 < 65536 and fd2 ~= 0 then
    local m = rawsys(0x1DD, 0, size, 3, 0x1, fd2, 0)
    ev("mmap_jitshm", string.format(',"ret":%d,"errno":%d', m, errno_now()))
    if m ~= -1 and m ~= 0 then
        ev("mmap_jitshm_prot", string.format(',"prot":%d', prot_of(m)))
    end
end

ev("done")

-- probe3: can we resolve and use the direct-memory API?
--   0x24F dynlib_dlsym(handle, name, &out)
--   sceKernelAllocateDirectMemory(searchStart, searchEnd, len, align, type, &phys)
--   sceKernelMapDirectMemory(&addr, len, prot, flags, phys, align)
-- If MapDirectMemory accepts a physical address we never allocated, that is
-- DRAM access from userland.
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
    logline(string.format('{"probe":"p3","name":"p3","c":%q%s}', c, extra or ""))
end
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end
local function rawsys(n, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    local a = { ... }
    if #a == 6 then return f(a[1], a[2], a[3], a[4], a[5], a[6]) end
    if #a == 5 then return f(a[1], a[2], a[3], a[4], a[5]) end
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if a[1] then return f(a[1]) end
    return f()
end

local function strbuf(s)
    local p = malloc(#s + 8)
    write_string(p, s)
    return p
end
local out = malloc(0x10)

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

-- ------------------------------------------------------------------ dlsym
local names = { "sceKernelAllocateDirectMemory", "sceKernelMapDirectMemory",
                "sceKernelGetDirectMemorySize", "sceKernelMmap",
                "sceKernelMprotect", "sceKernelJitCreateSharedMemory" }
local handles = { 0x2001, 0x1 }
local resolved = {}
for _, h in ipairs(handles) do
    for _, nm in ipairs(names) do
        local np = strbuf(nm)
        write64(out, 0)
        local r = rawsys(0x24F, h, np, out)
        local addr = read64(out)
        ev("dlsym", string.format(',"h":%s,"name":%q,"ret":%d,"errno":%d,"addr":%s',
            hx(h), nm, r, errno_now(), hx(addr)))
        if r == 0 and addr > 0x10000 and addr < 0x800000000000 then
            resolved[nm] = addr
        end
    end
end

-- ------------------------------------------------- allocate direct memory
local phys = malloc(0x10)
write64(phys, 0)
local ralloc
if resolved["sceKernelAllocateDirectMemory"] then
    local f = func_wrap(resolved["sceKernelAllocateDirectMemory"])
    ralloc = f(0, 0x40000000, 0x10000, 0x4000, 0, phys)
else
    ralloc = rawsys(0x274, 0, 0x40000000, 0x10000, 0x4000, 0, phys)
end
ev("alloc", string.format(',"ret":%s,"errno":%d,"phys":%s', hx(ralloc or 0), errno_now(), hx(read64(phys))))

-- ------------------------------------------------------ map direct memory
local apro = malloc(0x10)
local function map_try(tag, phys_addr)
    write64(apro, 0)
    local ret
    if resolved["sceKernelMapDirectMemory"] then
        local f = func_wrap(resolved["sceKernelMapDirectMemory"])
        ret = f(apro, 0x4000, 3, 0, phys_addr, 0x4000)
    else
        ret = rawsys(0x274, apro, 0x4000, 3, 0, phys_addr, 0x4000)
    end
    local a = read64(apro)
    ev("map", string.format(',"tag":%q,"phys":%s,"ret":%s,"errno":%d,"addr":%s',
        tag, hx(phys_addr), hx(ret or 0), errno_now(), hx(a)))
    return ret, a
end

local okalloc = resolved["sceKernelAllocateDirectMemory"] and ralloc and ralloc == 0
local p = read64(phys)
map_try("allocated", p)
map_try("low_1mb", 0x100000)
map_try("zero", 0)

ev("done")

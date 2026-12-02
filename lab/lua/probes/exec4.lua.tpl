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
    logline(string.format('{"probe":"p3","name":"exec","c":%q%s}', c, extra or ""))
end
local function sx(v)
    if type(v) ~= "number" then return string.format("%q", tostring(v)) end
    if v < 0 then return string.format("%d", v) end
    return string.format("%d", v)
end
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
local outm = malloc(0x40)
local function rawsys(n, a, b, c, d)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    if d then return f(a, b, c, d) end
    if c then return f(a, b, c) end
    if b then return f(a, b) end
    if a then return f(a) end
    return f()
end
local function pv(name, addr)
    memset(outm, 0, 0x40)
    local r = rawsys(0x223, addr, outm)
    if r ~= 0 then
        ev("pv_" .. name, string.format(',"addr":"0x%X","ret":%s,"errno":%d', addr, sx(r), errno_now()))
        return -1
    end
    ev("pv_" .. name, string.format(',"addr":"0x%X","start":"0x%X","end":"0x%X","prot":%d',
        addr, read64(outm), read64(outm + 8), read32(outm + 16) & 0xFF))
    return 0
end

-- ------------------------------------------------------------------
-- 1. request a real JIT shared memory object from the kernel
-- ------------------------------------------------------------------
local out = malloc(0x100)
memset(out, 0, 0x100)
ev("jit_create_pre", ',"size":65536,"maxprot":7')
local rc = jit_sceKernelJitCreateSharedMemory(0, 0x10000, 7, out)
local fd_exec = read32(out)
ev("jit_create", string.format(',"ret":%s,"fd":%d', sx(rc), fd_exec))

local fd_wr = -1
if rc == 0 and fd_exec > 0 then
    memset(out, 0, 0x100)
    local rc2 = jit_sceKernelJitCreateAliasOfSharedMemory(fd_exec, 3, out)
    local fd2 = read32(out)
    ev("jit_alias", string.format(',"ret":%s,"fd":%d', sx(rc2), fd2))
    if rc2 == 0 and fd2 > 0 then fd_wr = fd2 end
end

local exec_addr, rw_addr = 0, 0
if fd_exec > 0 then
    memset(out, 0, 0x100)
    local rc3 = jit_sceKernelJitMapSharedMemory(fd_exec, 7, out)
    local a3 = read64(out)
    ev("jit_map_x", string.format(',"ret":%s,"addr":"0x%X"', sx(rc3), a3))
    if a3 > 0 and a3 < 0x800000000000 then exec_addr = a3 end

    local m = syscall.mmap(0, 0x10000, 5, 0x1, fd_exec, 0)
    ev("mmap_x", string.format(',"ret":%s', sx(m)))
    if m > 0 and m < 0x800000000000 and exec_addr == 0 then exec_addr = m end
end
if fd_wr > 0 then
    memset(out, 0, 0x100)
    local rc4 = jit_sceKernelJitMapSharedMemory(fd_wr, 3, out)
    local a4 = read64(out)
    ev("jit_map_w", string.format(',"ret":%s,"addr":"0x%X"', sx(rc4), a4))
    if a4 > 0 and a4 < 0x800000000000 then rw_addr = a4 end

    local m2 = syscall.mmap(0, 0x10000, 3, 0x1, fd_wr, 0)
    ev("mmap_w", string.format(',"ret":%s', sx(m2)))
    if m2 > 0 and m2 < 0x800000000000 and rw_addr == 0 then rw_addr = m2 end
end
if exec_addr ~= 0 then pv("jit_x", exec_addr) end
if rw_addr ~= 0 then pv("jit_w", rw_addr) end

-- ------------------------------------------------------------------
-- 2. fallback: anon mapping + protection games
-- ------------------------------------------------------------------
if exec_addr == 0 or rw_addr == 0 then
    local m3 = syscall.mmap(0, 0x10000, 3, 0x1002, -1, 0)
    ev("anon_mmap", string.format(',"ret":%s', sx(m3)))
    if m3 > 0 and m3 < 0x800000000000 then
        local r1 = syscall.mprotect(m3, 0x10000, 7)
        ev("anon_mprotect7", string.format(',"ret":%s,"errno":%d', sx(r1), errno_now()))
        local r2 = rawsys(0x17B, m3, 0x10000, 0, 7)
        ev("anon_mtype_0_7", string.format(',"ret":%s,"errno":%d', sx(r2), errno_now()))
        local r3 = rawsys(0x17B, m3, 0x10000, 1, 7)
        ev("anon_mtype_1_7", string.format(',"ret":%s,"errno":%d', sx(r3), errno_now()))
        pv("anon_after", m3)
        if exec_addr == 0 then exec_addr = m3 end
        if rw_addr == 0 then rw_addr = m3 end
    end
end

-- ------------------------------------------------------------------
-- 3. write through the W view, execute at the X view
-- ------------------------------------------------------------------
local sc = string.char(0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3) -- mov eax,0x1337 ; ret
if exec_addr ~= 0 and rw_addr ~= 0 then
    ev("views", string.format(',"exec":"0x%X","rw":"0x%X","same":%s',
        exec_addr, rw_addr, tostring(exec_addr == rw_addr)))
    jit_write_buffer(rw_addr, sc)
    ev("readback_x", string.format(',"v":"0x%X"', jit_read64(exec_addr)))
    ev("readback_w", string.format(',"v":"0x%X"', jit_read64(rw_addr)))

    ev("pre_call_jit")
    local ok, res = pcall(function()
        local fn = jit_func_wrap(exec_addr)
        return fn()
    end)
    ev("post_call_jit", string.format(',"ok":%s,"ret":"0x%X"', tostring(ok), tonumber(res) or 0))
else
    ev("no_exec_route")
end

ev("done")

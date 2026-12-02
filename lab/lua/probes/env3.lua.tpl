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
    logline(string.format('{"probe":"p3","name":"env3","c":%q%s}', c, extra or ""))
end
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
local function rawsys(n, a, b, c, d)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    if d then return f(a, b, c, d) end
    if c then return f(a, b, c) end
    if b then return f(a, b) end
    if a then return f(a) end
    return f()
end

local outm = malloc(0x40)
local function pv(name, addr)
    if type(addr) ~= "number" or addr == 0 then
        ev("pv_" .. name, string.format(',"addr":"0x%X","err":"noaddr"', tonumber(addr) or 0))
        return -1
    end
    memset(outm, 0, 0x40)
    local r = rawsys(0x223, addr, outm)
    if r ~= 0 then
        ev("pv_" .. name, string.format(',"addr":"0x%X","ret":%d,"errno":%d', addr, r, errno_now()))
        return -1
    end
    local s, e, p = read64(outm), read64(outm + 8), read32(outm + 16)
    ev("pv_" .. name, string.format(
        ',"addr":"0x%X","start":"0x%X","end":"0x%X","size":"0x%X","prot":%d,"R":%s,"W":%s,"X":%s,"GR":%s,"GW":%s',
        addr, s, e, e - s, p,
        tostring(p & 1 ~= 0), tostring(p & 2 ~= 0), tostring(p & 4 ~= 0),
        tostring(p & 0x10 ~= 0), tostring(p & 0x20 ~= 0)))
    return p
end

local function rd64(name, addr)
    local ok, v = pcall(read64, addr)
    if ok then
        ev("rd_" .. name, string.format(',"addr":"0x%X","v":"0x%X"', addr, v))
    else
        ev("rd_" .. name, string.format(',"addr":"0x%X","err":%q', addr, tostring(v)))
    end
end

-- ---------------------------------------------------------------- constants
for _, k in ipairs({"JIT_BASE","SHELLCODE_BASE","SHELLCODE_SCRATCH","FAKE_RSP",
                    "BRIDGE_BASE","BRIDGE_BASE_SIZE","LUA_STATE","LEAK_R13",
                    "jit_memcpy_addr","jit_memset_addr","jit_calloc_addr",
                    "jit_getpid_addr","jit_libc_error_addr",
                    "jit_sceKernelVirtualQuery_addr","jit_sceKernelVirtualQueryAll_addr",
                    "jit_sceKernelGetModuleInfoFromAddr_addr",
                    "jit_sceKernelJitMapSharedMemory_addr",
                    "jit_sceKernelJitCreateAliasOfSharedMemory_addr"}) do
    local v = _G[k]
    if type(v) == "number" then
        ev("const_" .. k, string.format(',"v":"0x%X"', v))
    else
        ev("const_" .. k, string.format(',"t":%q', type(v)))
    end
end

-- ------------------------------------------------------------- protections
pv("BRIDGE_BASE", BRIDGE_BASE)
pv("BRIDGE_MID", BRIDGE_BASE + 0x400000)
pv("SHELLCODE_BASE", SHELLCODE_BASE)
pv("SCRATCH", SHELLCODE_SCRATCH)
pv("FAKE_RSP", FAKE_RSP)
pv("JIT_BASE", JIT_BASE)
pv("LIBKERNEL_BASE", LIBKERNEL_BASE)
pv("EBOOT_BASE", EBOOT_BASE)
pv("LIBC_BASE", LIBC_BASE)

rd64("shellcode_0", SHELLCODE_BASE)
rd64("shellcode_8", SHELLCODE_BASE + 8)
rd64("shellcode_10", SHELLCODE_BASE + 0x10)
rd64("scratch_0", SHELLCODE_SCRATCH)
rd64("fakersp_0", FAKE_RSP)

-- ------------------------------------------------------------ jit init/malloc
ev("pre_jit_init")
local ok, r = pcall(jit_init)
ev("post_jit_init", string.format(',"ok":%s,"ret":%q', tostring(ok), tostring(r)))

ev("pre_jit_malloc")
local p = nil
local ok2, r2 = pcall(function() p = jit_malloc(0x1000) end)
ev("post_jit_malloc", string.format(',"ok":%s,"ret":%q,"p":"0x%X"',
    tostring(ok2), tostring(r2), tonumber(p) or 0))

if type(p) == "number" and p > 0x10000 then
    local pp = pv("jit_alloc", p)
    rd64("jit_alloc_0", p)
    if pp >= 0 and (pp & 4) ~= 0 and (pp & 2) ~= 0 then
        write8(p + 0, 0xB8)   -- mov eax, 0x1337
        write8(p + 1, 0x37)
        write8(p + 2, 0x13)
        write8(p + 3, 0x00)
        write8(p + 4, 0x00)
        write8(p + 5, 0xC3)   -- ret
        ev("pre_call_jit_shellcode")
        local ok3, res = pcall(function()
            local fn = func_wrap(p)
            return fn()
        end)
        ev("post_call_jit_shellcode", string.format(',"ok":%s,"ret":%q', tostring(ok3), tostring(res)))
    else
        ev("jit_alloc_not_exec", string.format(',"prot":%d', pp))
    end
end

ev("done")

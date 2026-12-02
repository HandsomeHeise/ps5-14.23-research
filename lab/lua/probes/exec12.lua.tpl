-- exec12: is it the syscall instruction that kills the native thread?
-- 1) syscall from shellcode called synchronously (func_wrap, main thread)
-- 2) evf_create from shellcode, synchronously
-- 3) getpid loop in a pthread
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
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end

local code, labels, fixups = {}, {}, {}
local function db(...) for _, b in ipairs({ ... }) do code[#code + 1] = b & 0xFF end end
local function dq(v) for i = 0, 7 do db((v >> (8 * i)) & 0xFF) end end
local function mark(n) labels[n] = #code end
local function rel8(op, n) code[#code + 1] = op; code[#code + 1] = 0; fixups[#fixups + 1] = { idx = #code, name = n } end
local function assemble()
    for _, f in ipairs(fixups) do
        local rel = labels[f.name] - f.idx
        assert(rel >= -128 and rel <= 127, "rel8 out of range")
        code[f.idx] = rel & 0xFF
    end
    local t = {}
    for i = 1, #code do t[i] = string.char(code[i]) end
    return table.concat(t)
end
local function reset() code = {}; labels = {}; fixups = {} end

local base_fd_buf = jit_malloc(8)
local rw_fd_buf = jit_malloc(8)
local rx_fd_buf = jit_malloc(8)
local rw_addr_buf = jit_malloc(8)
local rx_addr_buf = malloc(8)
local name_buf = jit_malloc(16)
jit_write_buffer(name_buf, "exec12")
local cret = jit_sceKernelJitCreateSharedMemory(name_buf, 0x8000, 7, base_fd_buf)
local base_fd = jit_read32(base_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 3, rw_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 5, rx_fd_buf)
jit_sceKernelJitMapSharedMemory(jit_read32(rw_fd_buf), 3, rw_addr_buf)
local rw_addr = jit_read64(rw_addr_buf)
local main_rx_fd = jit_send_recv_fd(jit_read32(rx_fd_buf), NEW_JIT_SOCK, NEW_MAIN_SOCK)
sceKernelJitMapSharedMemory(main_rx_fd, 5, rx_addr_buf)
local rx_addr = read64(rx_addr_buf)
ev("boot", string.format(',"cret":%d,"pid":%d,"rx":%s', cret, syscall.getpid(0), hx(rx_addr)))
if rx_addr == 0 or rx_addr > 0x800000000000 then ev("map_fail"); ev("done"); return end

local function write_code(addr, bytes)
    local i = 0
    while i < #bytes do
        local chunk = bytes:sub(i + 1, i + 8)
        while #chunk < 8 do chunk = chunk .. "\xCC" end
        local v = 0
        for j = 8, 1, -1 do v = (v << 8) | chunk:byte(j) end
        jit_write64(addr + i, v)
        i = i + 8
    end
end

local out = malloc(0x40)
memset(out, 0, 0x40)
local oname = malloc(32)
write_string(oname, "e12obj")

-- ---------------------------------------------- 1) syscall getpid, sync call
reset()
db(0x49, 0xBF); dq(out + 0x00)     -- mov r15, out
db(0xB8, 0x14, 0x00, 0x00, 0x00)   -- mov eax, 0x14 getpid
db(0x0F, 0x05)                     -- syscall
db(0x49, 0x89, 0x07)               -- mov [r15], rax
db(0xC3)
write_code(rx_addr + 0x200, assemble())
ev("sync_getpid_pre")
local ok1, r1 = pcall(function() return func_wrap(rx_addr + 0x200)() end)
ev("sync_getpid", string.format(',"ok":%s,"ret":%s,"stored":%s',
    tostring(ok1), hx(tonumber(r1) or 0), hx(read64(out + 0x00))))

-- ------------------------------------------- 2) same via the libkernel stub
reset()
db(0x49, 0xBF); dq(out + 0x08)     -- mov r15, out+8
db(0xB8, 0x14, 0x00, 0x00, 0x00)   -- mov eax, 0x14 getpid
db(0x48, 0xBB); dq(syscall.syscall_address) -- mov rbx, stub (+7 = mov r10,rcx)
db(0xFF, 0xD3)                     -- call rbx
db(0x49, 0x89, 0x07)               -- mov [r15], rax
db(0xC3)
write_code(rx_addr + 0x280, assemble())
ev("sync_getpid_stub_pre", string.format(',"stub":%s', hx(syscall.syscall_address)))
local ok1b, r1b = pcall(function() return func_wrap(rx_addr + 0x280)() end)
ev("sync_getpid_stub", string.format(',"ok":%s,"ret":%s,"stored":%s',
    tostring(ok1b), hx(tonumber(r1b) or 0), hx(read64(out + 0x08))))

-- ------------------------------------------- 3) evf_create, sync call
reset()
db(0x49, 0xBF); dq(out + 0x10)     -- mov r15, out+0x10
db(0x48, 0xBE); dq(oname)          -- mov rsi, name
db(0x48, 0x89, 0xF7)               -- mov rdi, rsi
db(0x31, 0xD2)                     -- xor edx, edx
db(0x4D, 0x89, 0xFA)               -- mov r10, r15
db(0xB8, 0x1A, 0x02, 0x00, 0x00)   -- mov eax, 0x21A
db(0x0F, 0x05)                     -- syscall
db(0x49, 0x89, 0x47, 0x08)         -- mov [r15+8], rax
db(0xC3)
write_code(rx_addr + 0x300, assemble())
ev("sync_evf_pre")
local ok2, r2 = pcall(function() return func_wrap(rx_addr + 0x300)() end)
ev("sync_evf", string.format(',"ok":%s,"ret":%s,"handle":%s', tostring(ok2),
    hx(read64(out + 0x18)), hx(read32(out + 0x10))))

-- ------------------------------------------- 3) getpid loop in a pthread
reset()
db(0x49, 0xBC); dq(out + 0x20)     -- mov r12, cnt
db(0x49, 0xBD); dq(out + 0x28)     -- mov r13, lastpid
db(0x49, 0xBE); dq(out + 0x30)     -- mov r14, stop
mark("loop")
db(0xB8, 0x14, 0x00, 0x00, 0x00)   -- mov eax, getpid
db(0x0F, 0x05)                     -- syscall
db(0x49, 0x89, 0x45, 0x00)         -- mov [r13+0], rax  (last pid)
db(0x49, 0xFF, 0x04, 0x24)         -- inc qword [r12]
db(0x49, 0x8B, 0x06)               -- mov rax, [r14]   (stop)
db(0x48, 0x85, 0xC0)               -- test rax, rax
rel8(0x74, "loop")                 -- jz loop
db(0x31, 0xC0)
db(0xC3)
write_code(rx_addr + 0x400, assemble())
local thr = malloc(8)
write64(thr, 0)
local tname = malloc(16)
write_string(tname, "pidloop")
ev("thread_pre")
local ok3, ret3 = pcall(function() return scePthreadCreate(thr, 0, rx_addr + 0x400, 0, tname) end)
ev("thread_create", string.format(',"ok":%s,"ret":%d', tostring(ok3), tonumber(ret3) or -999))
microsleep(80000)
ev("thread_mid", string.format(',"count":%d,"lastpid":%s', read64(out + 0x20), hx(read64(out + 0x28))))
write64(out + 0x28, 1)
microsleep(50000)
ev("thread_end", string.format(',"count":%d', read64(out + 0x20)))
pcall(function() scePthreadJoin(read64(thr), 0) end)
ev("joined")
ev("done")

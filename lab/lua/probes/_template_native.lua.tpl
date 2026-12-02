-- _template_native.lua.tpl
-- Skeleton for probes that need native code / threads on 14.23.
-- Copy to <name>.lua.tpl and run with:  python lab/pc/lc.py p3 <ip> <name>
--
-- Ground rules (learned the hard way, see lab/docs/14.23-findings):
--  * never execute `syscall` yourself - `mov rax, num` + `call stub`
--  * never read libkernel/libc text (execute-only, read kills the process)
--  * jit_* helpers run in the ps2-emu-compiler process, everything else
--    (malloc/read64/write64/func_wrap/scePthreadCreate) runs in the main eboot
--  * the RX view must be mapped in the main process (jit_send_recv_fd dance)
--  * a fault in any thread kills the whole process - log a `pre` line first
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
    logline(string.format('{"probe":"p3","name":"tmpl","c":%q%s}', c, extra or ""))
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
-- raw syscall through the libkernel stub (main process)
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

-- ------------------------------------------------------------------ jitshm
local base_fd_buf = jit_malloc(8)
local rw_fd_buf = jit_malloc(8)
local rx_fd_buf = jit_malloc(8)
local rw_addr_buf = jit_malloc(8)
local rx_addr_buf = malloc(8)             -- main-process buffer!
local name_buf = jit_malloc(16)
jit_write_buffer(name_buf, "tmpl")
jit_sceKernelJitCreateSharedMemory(name_buf, 0x4000, 7, base_fd_buf)
local base_fd = jit_read32(base_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 3, rw_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 5, rx_fd_buf)
jit_sceKernelJitMapSharedMemory(jit_read32(rw_fd_buf), 3, rw_addr_buf)
local rw_addr = jit_read64(rw_addr_buf)
local main_rx_fd = jit_send_recv_fd(jit_read32(rx_fd_buf), NEW_JIT_SOCK, NEW_MAIN_SOCK)
sceKernelJitMapSharedMemory(main_rx_fd, 5, rx_addr_buf)
local rx_addr = read64(rx_addr_buf)
ev("boot", string.format(',"pid":%d,"rx":%s,"stub":%s',
    syscall.getpid(0), hx(rx_addr), hx(syscall.syscall_address)))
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

-- ---------------------------------------------------------------- assembler
local code, labels, fixups = {}, {}, {}
local function db(...) for _, b in ipairs({ ... }) do code[#code + 1] = b & 0xFF end end
local function dq(v) for i = 0, 7 do db((v >> (8 * i)) & 0xFF) end end
local function mark(n) labels[n] = #code end
local function rel8(op, n) code[#code + 1] = op; code[#code + 1] = 0; fixups[#fixups + 1] = { idx = #code, name = n } end
local function resetasm() code = {}; labels = {}; fixups = {} end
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

-- -------------------------------------------------------- example worker
-- r12 = stop flag, r13 = counter; loop until *stop != 0, then ret.
local ctrl = malloc(0x40)
local stop = ctrl + 0x00
local counter = ctrl + 0x08
write64(stop, 0); write64(counter, 0)
local entry = rx_addr + 0x200
resetasm()
db(0x49, 0xBC); dq(stop)              -- mov r12, stop
db(0x49, 0xBD); dq(counter)           -- mov r13, counter
mark("loop")
db(0x49, 0xFF, 0x45, 0x00)            -- inc qword [r13]
db(0x49, 0x8B, 0x04, 0x24)            -- mov rax, [r12]
db(0x48, 0x85, 0xC0)                  -- test rax, rax
rel8(0x74, "loop")                    -- jz loop
db(0x31, 0xC0)
db(0xC3)
write_code(entry, assemble())

local thr = malloc(8)
write64(thr, 0)
local tname = malloc(16)
write_string(tname, "tmpl")
local ok, ret = pcall(function() return scePthreadCreate(thr, 0, entry, 0, tname) end)
ev("create", string.format(',"ok":%s,"ret":%d', tostring(ok), tonumber(ret) or -999))
microsleep(50000)
local c1 = read64(counter)
write64(stop, 1)
microsleep(20000)
ev("worker", string.format(',"count":%d', c1))
pcall(function() scePthreadJoin(read64(thr), 0) end)

-- ------------------------------------------------------------------ body
-- ... your syscall experiments here (use rawsys / func_wrap on resolved
-- addresses / jit_syscall for the compiler process) ...
ev("errno", string.format(',"e":%d', errno_now()))

ev("done")

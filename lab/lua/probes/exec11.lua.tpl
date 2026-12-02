-- Same syscalls, two processes: main (masticore path) vs ps2-emu-compiler
-- (jit path). Some Sony syscalls returned EPERM in the main process - maybe
-- the compiler process has a different credential set.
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

ev("boot", ',"pid_main":' .. tostring(syscall.getpid(0)) .. ',"pid_comp":' .. tostring(jit_syscall.getpid(0)))

local mbuf = malloc(0x200)
local cbuf = jit_malloc(0x200)

local function run_main(num, a1, a2, a3)
    local f = func_wrap_with_rax(syscall.syscall_address, num)
    if a3 then return f(a1, a2, a3) end
    if a2 then return f(a1, a2) end
    if a1 then return f(a1) end
    return f()
end
local function run_comp(num, a1, a2, a3)
    local f = jit_func_wrap_with_rax(jit_syscall.syscall_address, num)
    if a3 then return f(a1, a2, a3) end
    if a2 then return f(a1, a2) end
    if a1 then return f(a1) end
    return f()
end

local function test(name, num, use_buf, size)
    memset(mbuf, 0, 0x200)
    jit_memset(cbuf, 0, 0x200)
    local r1, r2
    local ok1 = pcall(function() r1 = run_main(num, use_buf and mbuf or nil, size) end)
    local ok2 = pcall(function() r2 = run_comp(num, use_buf and cbuf or nil, size) end)
    ev("cmp_" .. name, string.format(',"num":"0x%X","main":%s,"comp":%s,"main_ok":%s,"comp_ok":%s',
        num, ok1 and hx(r1 or 0) or '"-"', ok2 and hx(r2 or 0) or '"-"',
        tostring(ok1), tostring(ok2)))
end

test("getpid",        0x14)
test("getuid",        0x18)
test("is_in_sandbox", 0x249, true, 4)
test("devmode",       0x25E)
test("vmmap_ts",      0x270)
test("sdk_ver",       0x287)
test("resident_cnt",  0x265, true, 8)
test("map_stats",     0x282, true, 0x100)
test("kern_mem",      0x286, true, 0x100)
test("paging_threads",0x263, true, 0x100)
test("proc_type",     0x264, true, 0x100)
test("authinfo",      0x24B, true, 0x100)
test("dl_get_list",   0x217, true, 0x100)
test("debug_rwmem",   0x26B)

ev("done")

-- Port of the official Luac0re payloads/shellcode_test.lua with UDP logging.
-- Key insight: the jit_* path runs in the ps2-emu-compiler process, the
-- masticore path (func_wrap/read64/write64/malloc) runs in the main eboot
-- process.  The RX view has to be mapped in the MAIN process.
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

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

local base_fd_buf = jit_malloc(8)
local rw_fd_buf = jit_malloc(8)
local rx_fd_buf = jit_malloc(8)
local rw_addr_buf = jit_malloc(8)
local rx_addr_buf = malloc(8)
local name_buf = jit_malloc(8)
if not (base_fd_buf and rw_fd_buf and rx_fd_buf and rw_addr_buf and rx_addr_buf and name_buf) then
    ev("alloc_fail"); ev("done"); return
end
jit_write_buffer(name_buf, "test")

local create_ret = jit_sceKernelJitCreateSharedMemory(name_buf, 0x4000, 7, base_fd_buf)
local base_fd = jit_read32(base_fd_buf)
ev("create", string.format(',"ret":%d,"fd":%s', create_ret, hx(base_fd)))

local rw_alias_ret = jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 3, rw_fd_buf)
local rx_alias_ret = jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 5, rx_fd_buf)
local rw_fd = jit_read32(rw_fd_buf)
local rx_fd = jit_read32(rx_fd_buf)
ev("alias", string.format(',"rw_ret":%d,"rx_ret":%d,"rw_fd":%s,"rx_fd":%s',
    rw_alias_ret, rx_alias_ret, hx(rw_fd), hx(rx_fd)))

local rw_map_ret = jit_sceKernelJitMapSharedMemory(rw_fd, 3, rw_addr_buf)
local rw_addr = jit_read64(rw_addr_buf)
ev("map_rw", string.format(',"ret":%d,"addr":%s', rw_map_ret, hx(rw_addr)))

local main_rx_fd = jit_send_recv_fd(rx_fd, NEW_JIT_SOCK, NEW_MAIN_SOCK)
ev("send_fd", string.format(',"fd":%d', main_rx_fd))

local rx_map_ret = sceKernelJitMapSharedMemory(main_rx_fd, 5, rx_addr_buf)
local rx_addr = read64(rx_addr_buf)
ev("map_rx", string.format(',"ret":%d,"addr":%s', rx_map_ret, hx(rx_addr)))

if rw_addr == 0 or rx_addr == 0 or rx_addr > 0x800000000000 then
    ev("map_fail"); ev("done"); return
end

-- mov eax, 0x1337 ; ret  (+ padding)
jit_write64(rw_addr, 0x0000C300001337B8)
jit_write64(rw_addr + 8, 0xCCCCCCCCCCCCCCCC)
ev("readback_main", string.format(',"v":%s', hx(read64(rx_addr))))

ev("pre_exec", string.format(',"addr":%s', hx(rx_addr)))
local ok, res = pcall(function()
    local fn = func_wrap(rx_addr)
    return fn()
end)
ev("post_exec", string.format(',"ok":%s,"ret":"0x%X"', tostring(ok), tonumber(res) or 0))
ev("done")

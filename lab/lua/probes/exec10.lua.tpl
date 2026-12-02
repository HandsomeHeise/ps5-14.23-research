-- Native thread harness: jitshm RW/RX pair, code written from the compiler
-- process, RX view mapped in the main process, entry point started with
-- scePthreadCreate (masticore path = main process).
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
local function u64(v)
    local t = {}
    for i = 0, 7 do t[#t + 1] = string.char((v >> (8 * i)) & 0xFF) end
    return table.concat(t)
end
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

ev("boot", ',"pid":' .. tostring(syscall.getpid(0)))

-- ---------------------------------------------------------------- jitshm pair
local base_fd_buf = jit_malloc(8)
local rw_fd_buf = jit_malloc(8)
local rx_fd_buf = jit_malloc(8)
local rw_addr_buf = jit_malloc(8)
local rx_addr_buf = malloc(8)
local name_buf = jit_malloc(8)
jit_write_buffer(name_buf, "racesc")
local cret = jit_sceKernelJitCreateSharedMemory(name_buf, 0x8000, 7, base_fd_buf)
local base_fd = jit_read32(base_fd_buf)
local a1 = jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 3, rw_fd_buf)
local a2 = jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 5, rx_fd_buf)
local rw_fd, rx_fd = jit_read32(rw_fd_buf), jit_read32(rx_fd_buf)
local m1 = jit_sceKernelJitMapSharedMemory(rw_fd, 3, rw_addr_buf)
local rw_addr = jit_read64(rw_addr_buf)
local main_rx_fd = jit_send_recv_fd(rx_fd, NEW_JIT_SOCK, NEW_MAIN_SOCK)
local m2 = sceKernelJitMapSharedMemory(main_rx_fd, 5, rx_addr_buf)
local rx_addr = read64(rx_addr_buf)
ev("jit", string.format(',"cret":%d,"base":%s,"rwmap":%d,"rw":%s,"rxmap":%d,"rx":%s,"mainfd":%d',
    cret, hx(base_fd), m1, hx(rw_addr), m2, hx(rx_addr), main_rx_fd))
if rx_addr == 0 or rx_addr > 0x800000000000 then ev("map_fail"); ev("done"); return end

-- ------------------------------------------------------- worker shellcode
local counter = malloc(8)
local stop    = malloc(8)
write64(counter, 0)
write64(stop, 0)

local entry = rx_addr + 0x200
-- loop: inc [counter] ; if [stop] != 0 -> ret
local sc = "\x48\xB8" .. u64(counter) ..      -- mov rax, counter
           "\x48\xFF\x00" ..                  -- inc qword [rax]
           "\x48\xB8" .. u64(stop) ..         -- mov rax, stop
           "\x48\x8B\x00" ..                  -- mov rax, [rax]
           "\x48\x85\xC0" ..                  -- test rax, rax
           "\x74\xE1" ..                      -- je loop
           "\xC3"
write_code(entry, sc)
ev("sc_written", string.format(',"entry":%s,"len":%d,"counter":%s,"stop":%s',
    hx(entry), #sc, hx(counter), hx(stop)))
ev("sc_readback", string.format(',"v":%s', hx(read64(entry))))

-- ------------------------------------------------------------- thread test
local thr = malloc(8)
write64(thr, 0)
local tname = malloc(16)
write_string(tname, "racethr")
ev("pre_pthread_create")
local pc_ok, pc_ret = pcall(function()
    return scePthreadCreate(thr, 0, entry, 0, tname)
end)
ev("pthread_create", string.format(',"ok":%s,"ret":%d,"handle":%s',
    tostring(pc_ok), tonumber(pc_ret) or -999, hx(read64(thr))))

microsleep(300000)
local c1 = read64(counter)
ev("after_300ms", string.format(',"count":%d', c1))
write64(stop, 1)
microsleep(150000)
local c2 = read64(counter)
ev("after_stop", string.format(',"count":%d,"delta":%d', c2, c2 - c1))

local pcj_ok, pcj_ret = pcall(function()
    return scePthreadJoin(read64(thr), 0)
end)
ev("pthread_join", string.format(',"ok":%s,"ret":%d', tostring(pcj_ok), tonumber(pcj_ret) or -999))

ev("done")

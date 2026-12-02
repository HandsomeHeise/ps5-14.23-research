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

local function q(v)
    local t = {}
    for i = 0, 7 do t[#t + 1] = string.format("%02x", (v >> (8 * i)) & 0xFF) end
    return table.concat(t)
end

-- ------------------------------------------------------------------ sync call
local sync_sc = "b837130000c3"  -- mov eax, 0x1337 ; ret
write_shellcode(SHELLCODE_BASE, sync_sc)
ev("sync_bytes", string.format(',"v":"0x%X"', read64(SHELLCODE_BASE)))

ev("pre_call_jit")
local ok, res = pcall(function()
    local fn = jit_func_wrap(SHELLCODE_BASE)
    return fn()
end)
ev("post_call_jit", string.format(',"ok":%s,"ret":"0x%X"', tostring(ok), tonumber(res) or 0))

ev("pre_call_mast")
local ok2, res2 = pcall(function()
    local fn = func_wrap(SHELLCODE_BASE)
    return fn()
end)
ev("post_call_mast", string.format(',"ok":%s,"ret":"0x%X"', tostring(ok2), tonumber(res2) or 0))

-- ---------------------------------------------------------------- thread test
local cnt = malloc(0x40)
local stop = malloc(0x40)
local thr = malloc(0x40)
write64(cnt, 0)
write64(stop, 0)
write64(thr, 0)
local cnt_addr = cnt
local stop_addr = stop
ev("addrs", string.format(',"cnt":"0x%X","stop":"0x%X","thr":"0x%X","code":"0x%X"',
    cnt_addr, stop_addr, thr, SHELLCODE_BASE + 0x1000))

-- mov rax,[cnt] / inc / mov [cnt] ; loop until [stop] != 0
local thread_sc =
    "48b8" .. q(cnt_addr) ..
    "48ba" .. q(stop_addr) ..
    "488b08" .. "48ffc1" .. "488908" ..     -- rax=[cnt]; inc rcx; [cnt]=rcx
    "488b0a" .. "4885c9" ..                  -- rcx=[stop]; test
    "7505" .. "f390" .. "ebeb" .. "90" ..    -- jne done; pause; jmp loop; pad
    "c3"
write_shellcode(SHELLCODE_BASE + 0x1000, thread_sc)
ev("thread_bytes", string.format(',"v":"0x%X"', read64(SHELLCODE_BASE + 0x1000)))

local create = EBOOT_OFFSETS.scePthreadCreate
ev("create_addr", string.format(',"v":"0x%X"', create))

ev("pre_pthread_create")
local ok3, r3 = pcall(function()
    local fn = jit_func_wrap(create)
    return fn(thr, 0, SHELLCODE_BASE + 0x1000, 0, 0)
end)
ev("post_pthread_create", string.format(',"ok":%s,"ret":%d', tostring(ok3), tonumber(r3) or -999))

microsleep(200000)
local c1 = read64(cnt)
ev("after_200ms", string.format(',"cnt":%d', c1))

write64(stop, 1)
microsleep(50000)
local c2 = read64(cnt)
ev("after_stop", string.format(',"cnt":%d,"stopped":%s', c2, tostring(c2 == c1)))

ev("done")

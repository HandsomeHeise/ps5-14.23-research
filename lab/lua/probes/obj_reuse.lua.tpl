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
local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end
local function rawsys(n, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    local a = { ... }
    if #a == 5 then return f(a[1], a[2], a[3], a[4], a[5]) end
    if #a == 4 then return f(a[1], a[2], a[3], a[4]) end
    if #a == 3 then return f(a[1], a[2], a[3]) end
    if #a == 2 then return f(a[1], a[2]) end
    if #a == 1 then return f(a[1]) end
    return f()
end
local function call(tag, n, ...)
    local r = rawsys(n, ...)
    local e = (r == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"obj_reuse","c":%q,"ret":%d,"errno":%d}', tag, r, e))
    return r
end

local function mkname(s)
    local p = malloc(0x40)
    memset(p, 0, 0x40)
    for i = 1, #s do write8(p + i - 1, s:byte(i)) end
    return p
end

local nm = mkname("p3obj")
local out = malloc(8)

-- ---- 1. evf A create ------------------------------------------------------
local a = call("evf_A", 0x21A, nm, 0, 0, out)
-- ---- 2. delete A ---------------------------------------------------------
call("evf_A_delete", 0x21B, a)
-- ---- 3. evf B create: same slot? ----------------------------------------
local b = call("evf_B", 0x21A, nm, 0, 0, out)
logline(string.format('{"probe":"p3","name":"obj_reuse","c":"evf_reuse","a":%d,"b":%d,"same":%s}',
    a, b, tostring(a == b)))

-- ---- 4. osem create with both conventions -------------------------------
local s4 = call("osem_create_4", 0x225, nm, 0, 1, out)
local s5 = call("osem_create_5", 0x225, nm, 0, 1, 4, out)
logline(string.format('{"probe":"p3","name":"obj_reuse","c":"osem_ids","s4":%d,"s5":%d}', s4, s5))
logline(string.format('{"probe":"p3","name":"obj_reuse","c":"vs_evf","b":%d,"s4":%d,"s5":%d}', b, s4, s5))

-- ---- 5. post/trywait on whichever osem handle looks valid ---------------
local s = (s5 and s5 > 0) and s5 or s4
if s and s > 0 then
    local pat = malloc(8)
    write64(pat, 0)
    call("osem_trywait_empty", 0x22A, s, pat)
    call("osem_post", 0x22B, s, 1)
    call("osem_trywait_set", 0x22A, s, pat)
    logline(string.format('{"probe":"p3","name":"obj_reuse","c":"osem_count","count":%d}', read64(pat)))
    call("osem_delete", 0x226, s)
    -- reuse check across types: sem slot then evf
    local c = call("evf_C_after_sem", 0x21A, nm, 0, 0, out)
    logline(string.format('{"probe":"p3","name":"obj_reuse","c":"slot_after_sem","sem":%d,"evf_c":%d}', s, c))
    call("evf_C_delete", 0x21B, c)
end

call("evf_B_delete", 0x21B, b)

-- ---- 6. back-to-back evf creates to see the id sequence -----------------
local x = call("evf_X", 0x21A, nm, 0, 0, out)
local y = call("evf_Y", 0x21A, nm, 0, 0, out)
logline(string.format('{"probe":"p3","name":"obj_reuse","c":"sequence","x":%d,"y":%d}', x, y))
call("evf_X_delete", 0x21B, x)
call("evf_Y_delete", 0x21B, y)

logline('{"probe":"p3","name":"obj_reuse","done":true}')

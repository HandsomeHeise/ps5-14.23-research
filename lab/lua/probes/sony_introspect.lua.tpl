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

-- Sony/system introspection syscalls from the 0x200-0x270 zone.
-- These are all read-only queries. We call them with VALID buffers so that a
-- NULL-arg EFAULT cannot mask whether the syscall actually works.
-- Every call is isolated: pcall + per-call errno capture.

local function errno_now()
    local e = -1
    pcall(function()
        local v = read64(libc_error())
        if v > 0 and v < 4096 then e = v end
    end)
    return e
end

local function call(tag, num, ...)
    local f = func_wrap_with_rax(syscall.syscall_address, num)
    local args = { ... }
    local n = #args
    local ok, ret
    if n == 0 then ok, ret = pcall(f)
    elseif n == 1 then ok, ret = pcall(f, args[1])
    elseif n == 2 then ok, ret = pcall(f, args[1], args[2])
    elseif n == 3 then ok, ret = pcall(f, args[1], args[2], args[3])
    elseif n == 4 then ok, ret = pcall(f, args[1], args[2], args[3], args[4])
    else ok, ret = pcall(f, args[1], args[2], args[3], args[4], args[5]) end
    if not ok then
        logline(string.format('{"probe":"p3","name":"sony_introspect","c":"%s","err":%q}', tag, tostring(ret)))
        return nil
    end
    local e = (ret == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"sony_introspect","c":"%s","ret":%q,"errno":%d}', tag, tostring(ret), e))
    return ret
end

local buf = malloc(0x2000)
memset(buf, 0, 0x2000)
local small = malloc(0x100)
memset(small, 0, 0x100)

-- argument-free / trivial queries first
-- NOTE: 0x2C1 get_phys_page_size (kill #48) and 0x2C9
-- get_ppr_sdk_compiled_version (kill #49, even with a valid buffer) are NEVER
-- called here. They are excluded from every payload.
call("is_development_mode", 0x25E)
call("get_sdk_compiled_version", 0x287, small)

-- highest-value queries first, so a panic costs the least information
call("is_in_sandbox", 0x249, 0, 0)
local n = call("mname", 0x24C, small, 0x100)
if n and n > 0 and n < 0x100 then
    local s = ""
    for i = 0, n - 1 do s = s .. string.char(read8(small + i)) end
    logline(string.format('{"probe":"p3","name":"sony_introspect","c":"mname_value","ret":%q}', s))
end
call("dynlib_get_list", 0x250, buf, 0x1000, small)
call("dynlib_get_list2", 0x293, buf, 0x1000, small)
call("dynlib_get_proc_param", 0x256, buf, 0x1000)
call("get_proc_type_info", 0x264, buf)
call("dl_get_list", 0x217, buf, 0x1000, small)
call("dl_get_info", 0x218, 0, buf, 0x100)

-- remaining read-only queries
call("get_authinfo", 0x24B, 1, buf, 0x100)
call("get_self_auth_info", 0x25F, buf, 0x100)
call("thr_get_name", 0x268, 0, small, 0x100)
call("get_vm_map_timestamp", 0x270, small)
call("get_cpu_usage_all", 0x273, buf, 0x2000)
call("get_cpu_usage_proc", 0x281, buf, 0x2000)
call("get_map_statistics", 0x282, buf, 0x2000)
call("get_kernel_mem_statistics", 0x286, buf, 0x2000)
call("get_paging_stats_of_all_threads", 0x263, buf, 0x2000)
call("get_paging_stats_of_all_objects", 0x26A, buf, 0x2000)
call("get_bio_usage_all", 0x29B, buf, 0x2000)
call("get_resident_count", 0x265, 1)

logline('{"probe":"p3","name":"sony_introspect","done":true}')

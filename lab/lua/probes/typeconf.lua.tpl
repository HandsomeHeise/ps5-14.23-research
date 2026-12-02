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
local function rawsys(n, a, b, c, d)
    local f = func_wrap_with_rax(syscall.syscall_address, n)
    if d then return f(a, b, c, d) end
    if c then return f(a, b, c) end
    if b then return f(a, b) end
    if a then return f(a) end
    return f()
end
local function pre(tag)
    logline(string.format('{"probe":"p3","name":"typeconf","phase":"pre","c":%q}', tag))
end
local function post(tag, r)
    local e = (r == -1) and errno_now() or -1
    logline(string.format('{"probe":"p3","name":"typeconf","phase":"post","c":%q,"ret":%d,"errno":%d}', tag, r, e))
    return r
end

local nm = malloc(0x40)
memset(nm, 0, 0x40)
for i = 1, #"p3tc" do write8(nm + i - 1, ("p3tc"):byte(i)) end
local out = malloc(8)
write64(out, 0)

-- create one evf and one osem
pre("evf_create")
local ea = post("evf_create", rawsys(0x21A, nm, 0, 0, out))
pre("osem_create")
local sa = post("osem_create", rawsys(0x225, nm, 0, 1, out))
logline(string.format('{"probe":"p3","name":"typeconf","c":"handles","evf":%d,"sem":%d}', ea, sa))

-- ==========================================================================
-- A. cross-type: use the evf handle in the semaphore API and vice versa.
--    A missing type tag check shows up as a 0 return instead of EINVAL/EBADF.
-- ==========================================================================
pre("osem_post_on_evf")
post("osem_post_on_evf", rawsys(0x22B, ea, 1))

pre("osem_trywait_on_evf")
post("osem_trywait_on_evf", rawsys(0x22A, ea, out))

pre("osem_cancel_on_evf")
post("osem_cancel_on_evf", rawsys(0x22C, ea, 1, out))

pre("evf_set_on_sem")
post("evf_set_on_sem", rawsys(0x220, sa, 1))

pre("evf_trywait_on_sem")
post("evf_trywait_on_sem", rawsys(0x21F, sa, 1, 1, out))

pre("evf_cancel_on_sem")
post("evf_cancel_on_sem", rawsys(0x222, sa, 1, out))

-- ==========================================================================
-- B. stale handle: delete the evf, then keep using its old handle.
--    Some implementations check only the slot index, not the generation.
-- ==========================================================================
pre("evf_delete")
post("evf_delete", rawsys(0x21B, ea))

pre("stale_trywait")
post("stale_trywait", rawsys(0x21F, ea, 1, 1, out))

pre("stale_cancel")
post("stale_cancel", rawsys(0x222, ea, 1, out))

pre("stale_set")
post("stale_set", rawsys(0x220, ea, 1))

pre("stale_clear")
post("stale_clear", rawsys(0x221, ea, 1))

pre("stale_close")
post("stale_close", rawsys(0x21D, ea))

-- allocate a fresh object into the freed slot, then use the OLD handle again
pre("evf_new")
local eb = post("evf_new", rawsys(0x21A, nm, 0, 0, out))
logline(string.format('{"probe":"p3","name":"typeconf","c":"new_handle","old":%d,"new":%d}', ea, eb))

pre("old_handle_trywait_after_realloc")
post("old_handle_trywait_after_realloc", rawsys(0x21F, ea, 1, 1, out))

pre("old_handle_set_after_realloc")
post("old_handle_set_after_realloc", rawsys(0x220, ea, 1))

pre("new_handle_trywait")
post("new_handle_trywait", rawsys(0x21F, eb, 1, 1, out))

pre("evf_delete_new")
post("evf_delete_new", rawsys(0x21B, eb))
pre("sem_delete")
post("sem_delete", rawsys(0x226, sa))

logline('{"probe":"p3","name":"typeconf","done":true}')

-- scan1: native scan of the mappable physical window for marker strings.
-- Maps 64 MB chunks with sceKernelMapDirectMemory and lets shellcode walk them
-- at memory speed.  Prints only chunks/patterns with hits.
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
    logline(string.format('{"probe":"p3","name":"scan","c":%q%s}', c, extra or ""))
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end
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
local function strbuf(s)
    local p = malloc(#s + 8)
    write_string(p, s)
    return p
end

-- ---------------------------------------------------------------- jitshm
local base_fd_buf = jit_malloc(8)
local rw_fd_buf = jit_malloc(8)
local rx_fd_buf = jit_malloc(8)
local rw_addr_buf = jit_malloc(8)
local rx_addr_buf = malloc(8)
local name_buf = jit_malloc(16)
jit_write_buffer(name_buf, "scan1")
jit_sceKernelJitCreateSharedMemory(name_buf, 0x4000, 7, base_fd_buf)
local base_fd = jit_read32(base_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 3, rw_fd_buf)
jit_sceKernelJitCreateAliasOfSharedMemory(base_fd, 5, rx_fd_buf)
jit_sceKernelJitMapSharedMemory(jit_read32(rw_fd_buf), 3, rw_addr_buf)
local rw_addr = jit_read64(rw_addr_buf)
local main_rx_fd = jit_send_recv_fd(jit_read32(rx_fd_buf), NEW_JIT_SOCK, NEW_MAIN_SOCK)
sceKernelJitMapSharedMemory(main_rx_fd, 5, rx_addr_buf)
local rx_addr = read64(rx_addr_buf)
ev("boot", string.format(',"pid":%d,"rx":%s', syscall.getpid(0), hx(rx_addr)))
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

-- scanner: r12=ptr r13=end r14=pattern r15=results
local function build_scanner(start_va, end_va, pattern, res)
    code = {}; labels = {}; fixups = {}
    db(0x49, 0xBC); dq(start_va)      -- mov r12, start
    db(0x49, 0xBD); dq(end_va)        -- mov r13, end
    db(0x49, 0xBE); dq(pattern)       -- mov r14, pattern
    db(0x49, 0xBF); dq(res)           -- mov r15, results
    db(0x31, 0xDB)                    -- xor ebx, ebx   (count)
    mark("loop")
    db(0x4D, 0x39, 0xEC)              -- cmp r12, r13
    rel8(0x73, "done")                -- jae done
    db(0x49, 0x8B, 0x04, 0x24)        -- mov rax, [r12]
    db(0x4C, 0x39, 0xF0)              -- cmp rax, r14
    rel8(0x75, "skip")                -- jne skip
    db(0x83, 0xFB, 0x08)              -- cmp ebx, 8
    rel8(0x73, "skip")                -- jae skip
    db(0x4D, 0x89, 0x24, 0xDF)        -- mov [r15+rbx*8], r12
    db(0xFF, 0xC3)                    -- inc ebx
    mark("skip")
    db(0x49, 0x83, 0xC4, 0x08)        -- add r12, 8
    rel8(0xEB, "loop")                -- jmp loop
    mark("done")
    db(0x49, 0x89, 0x5F, 0x40)        -- mov [r15+0x40], rbx
    db(0x31, 0xC0)
    db(0xC3)
    return assemble()
end

-- ---------------------------------------------------------------- mapping
local out = malloc(0x10)
write64(out, 0)
rawsys(0x24F, 0x2001, strbuf("sceKernelMapDirectMemory"), out)
local fm = func_wrap(read64(out))

local res = malloc(0x80)
local patterns = {
    { name = "FreeBSD",  pat = 0x2044534265657246 }, -- "FreeBSD "
    { name = "ps2-emu",  pat = 0x2D756D652D327370 }, -- "ps2-emu-"
    { name = "CUSA0349", pat = 0x3934333041535543 }, -- "CUSA0349"
    { name = "libkerne", pat = 0x656E72656B62696C }, -- "libkerne"
    { name = "SceKerne", pat = 0x656E72654B656353 }, -- "SceKerne"
    { name = "Sony Int", pat = 0x746E4920796E6F53 }, -- "Sony Int"
}

local CHUNK = 0x4000000
local LIMIT = 0x54000000
local total_hits = 0

for phys = 0, LIMIT - 1, CHUNK do
    local ap = malloc(0x10)
    write64(ap, 0)
    local r = fm(ap, CHUNK, 3, 0, phys, 0x10000)
    local va = read64(ap)
    if r == 0 and va ~= 0 then
        for _, p in ipairs(patterns) do
            memset(res, 0, 0x80)
            local sc = build_scanner(va, va + CHUNK, p.pat, res)
            write_code(rx_addr + 0x200, sc)
            local ok = pcall(function() return func_wrap(rx_addr + 0x200)() end)
            local n = read64(res + 0x40)
            if ok and n and n > 0 then
                total_hits = total_hits + n
                local hits = {}
                for i = 0, math.min(n, 8) - 1 do
                    local hit = read64(res + i * 8)
                    local off = hit - va
                    hits[#hits + 1] = string.format('"0x%X"', phys + off)
                end
                ev("hit", string.format(',"pat":%q,"phys_chunk":%s,"n":%d,"at":[%s]',
                    p.name, hx(phys), n, table.concat(hits, ",")))
            end
        end
    else
        ev("skip_chunk", string.format(',"phys":%s,"ret":%s', hx(phys), hx(r or 0)))
    end
end

ev("summary", string.format(',"total_hits":%d', total_hits))
ev("done")

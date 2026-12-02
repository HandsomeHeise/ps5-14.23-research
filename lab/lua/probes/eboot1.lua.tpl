-- eboot1: parse the mapped eboot ELF header, program headers and dynamic
-- section, then dump the imported symbol names (.dynstr).  Read-only.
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
    logline(string.format('{"probe":"p3","name":"elf","c":%q%s}', c, extra or ""))
end
local function hx(v) if type(v) ~= "number" then return '"-"' end return string.format('"0x%X"', v) end

ev("boot", string.format(',"eboot":%s,"pid":%d', hx(EBOOT_BASE), syscall.getpid(0)))
local base = EBOOT_BASE
if not base or base == 0 then ev("no_base"); ev("done"); return end

-- ------------------------------------------------------------------ ehdr
local magic = string.char(read8(base), read8(base + 1), read8(base + 2), read8(base + 3))
local e_type = read16(base + 0x10)
local e_machine = read16(base + 0x12)
local e_version = read32(base + 0x14)
local e_entry = read64(base + 0x18)
local e_phoff = read64(base + 0x20)
local e_shoff = read64(base + 0x28)
local e_flags = read32(base + 0x30)
local e_ehsize = read16(base + 0x34)
local e_phentsize = read16(base + 0x36)
local e_phnum = read16(base + 0x38)
local e_shentsize = read16(base + 0x3A)
local e_shnum = read16(base + 0x3C)
local e_shstrndx = read16(base + 0x3E)
ev("ehdr", string.format(',"magic":%q,"type":%d,"machine":%d,"ver":%d,"entry":%s,"phoff":%s,"phnum":%d,"phentsize":%d,"shoff":%s,"shnum":%d,"shstrndx":%d',
    magic, e_type, e_machine, e_version, hx(e_entry), hx(e_phoff), e_phnum, e_phentsize,
    hx(e_shoff), e_shnum, e_shstrndx))

-- ------------------------------------------------------------------ phdrs
local dyn_addr, dyn_size = nil, nil
for i = 0, e_phnum - 1 do
    local p = base + e_phoff + i * e_phentsize
    local ptype = read32(p)
    local pflags = read32(p + 4)
    local poff = read64(p + 8)
    local pvaddr = read64(p + 0x10)
    local pfilesz = read64(p + 0x20)
    local pmemsz = read64(p + 0x28)
    ev("phdr", string.format(',"i":%d,"type":%d,"flags":%d,"off":%s,"vaddr":%s,"filesz":%s,"memsz":%s',
        i, ptype, pflags, hx(poff), hx(pvaddr), hx(pfilesz), hx(pmemsz)))
    if ptype == 2 then dyn_addr = pvaddr; dyn_size = pmemsz end
end
if not dyn_addr then ev("no_dynamic"); ev("done"); return end
if dyn_addr < base then dyn_addr = base + dyn_addr end

-- --------------------------------------------------------------- dynamic
local tags = {}
local kv = {}
for i = 0, 63 do
    local t = read64(dyn_addr + i * 16)
    local v = read64(dyn_addr + i * 16 + 8)
    if t == 0 then break end
    kv[i] = { t, v }
end
local function get(tag)
    for _, e in ipairs(kv) do if e[1] == tag then return e[2] end end
    return nil
end
local function absaddr(v) if v and v < base then return base + v end return v end

local strtab = get(1)
local symtab = get(6)
local jmprel = get(23)
local pltrelsz = get(2)
local rela = get(7)
local relasz = get(8)
local hash = get(4)
local gnu_hash = get(0x6ffffef5)
local init = get(12)
local soname = get(14)
local needed_count = 0
for _, e in ipairs(kv) do if e[1] == 1 then needed_count = needed_count + 1 end end
ev("dynamic", string.format(',"strtab":%s,"symtab":%s,"jmprel":%s,"pltrelsz":%s,"rela":%s,"relasz":%s,"hash":%s,"gnu_hash":%s,"init":%s,"soname":%s,"needed":%d',
    hx(absaddr(strtab) or 0), hx(absaddr(symtab) or 0), hx(absaddr(jmprel) or 0), hx(pltrelsz or 0),
    hx(absaddr(rela) or 0), hx(relasz or 0), hx(absaddr(hash) or 0), hx(absaddr(gnu_hash) or 0),
    hx(absaddr(init) or 0), hx(absaddr(soname) or 0), needed_count))

-- soname + needed libs
local function cstr(addr, max)
    local s = ""
    for i = 0, max - 1 do
        local c = read8(addr + i)
        if c == 0 then break end
        s = s .. string.char(c)
    end
    return s
end
if soname then ev("soname", string.format(',"s":%q', cstr(absaddr(soname), 128))) end
local libs = {}
for _, e in ipairs(kv) do
    if e[1] == 1 then
        local ok, s = pcall(cstr, absaddr(e[2]), 96)
        if ok and #s > 0 then libs[#libs + 1] = s end
    end
end
ev("needed", string.format(',"libs":"%s"', table.concat(libs, "|")))

-- ------------------------------------------------------------- dynstr dump
local function read_bytes(addr, n)
    local t = {}
    local i = 0
    while i < n do
        local v = read64(addr + i)
        for j = 0, 7 do t[#t + 1] = string.char((v >> (8 * j)) & 0xFF) end
        i = i + 8
    end
    return table.concat(t):sub(1, n)
end
if strtab then
    local sa = absaddr(strtab)
    local LIMIT = 0x8000
    local raw = read_bytes(sa, LIMIT)
    local strings, cur, ncur = {}, {}, 0
    for i = 1, #raw do
        local c = raw:byte(i)
        if c == 0 then
            if ncur >= 4 then strings[#strings + 1] = table.concat(cur) end
            cur, ncur = {}, 0
        elseif c >= 32 and c < 127 then
            cur[#cur + 1] = string.char(c)
            ncur = ncur + 1
        else
            cur, ncur = {}, 0
        end
    end
    ev("strtab_count", string.format(',"n":%d', #strings))
    local buf = {}
    for i = 1, #strings do
        buf[#buf + 1] = strings[i]
        if #buf >= 8 or i == #strings then
            ev("strs", string.format(',"s":%q', table.concat(buf, "|")))
            buf = {}
        end
    end
end

ev("done")

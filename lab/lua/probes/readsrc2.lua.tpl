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
local function sendline(s)
    pcall(syscall.sendto, log_sock, s .. "\n", #s + 1, 0, log_addr, 16)
end
local function logline(s)
    print(s)
    sendline(s)
end
local function ev(c, extra)
    logline(string.format('{"probe":"p3","name":"src","c":%q%s}', c, extra or ""))
end
local function hex(s)
    local t = {}
    for i = 1, #s do t[i] = string.format("%02x", s:byte(i)) end
    return table.concat(t)
end

local function dumpfile(path, maxlen)
    local ok, src = pcall(file_read, path)
    if not ok or type(src) ~= "string" then
        ev("read_fail", string.format(',"path":%q,"err":%q', path, tostring(src)))
        return
    end
    local n = #src
    ev("size", string.format(',"path":%q,"n":%d', path, n))
    local lim = math.min(n, maxlen)
    local CH = 192
    local off = 0
    while off < lim do
        local chunk = src:sub(off + 1, math.min(off + CH, lim))
        sendline(string.format('{"probe":"p3","name":"src","c":"chunk","path":%q,"off":%d,"len":%d,"hex":"%s"}',
            path, off, #chunk, hex(chunk)))
        off = off + CH
    end
    ev("chunk_end", string.format(',"path":%q,"off":%d', path, off))
end

local base = "/savedata0/lua/"
local files = {
    "global.lua", "memory.lua", "func.lua", "misc.lua", "remotelualoader.lua",
    "jit.lua", "auto.lua",
    "jit/init.lua", "jit/jit.lua", "jit/global.lua", "jit/memory.lua",
    "jit/func.lua", "jit/misc.lua", "jit/rop.lua", "jit/syscall.lua",
    "jit/remotelualoader.lua", "jit/base.lua", "jit/exploit.lua",
}
for _, f in ipairs(files) do
    dumpfile(base .. f, 24576)
end

dumpfile("/av_contents/content_tmp/lua_log.txt", 8192)

local function bufhex(p, n)
    local t = {}
    for i = 0, n - 1 do t[#t + 1] = string.format("%02x", read8(p + i) & 0xFF) end
    return table.concat(t)
end

-- directory listing as raw hex (best effort)
local function ls(dir)
    local ok, fd = pcall(syscall.open, dir, O_RDONLY, 0)
    ev("ls_open", string.format(',"dir":%q,"ok":%s,"fd":%d', dir, tostring(ok), tonumber(fd) or -999))
    if not ok or type(fd) ~= "number" or fd < 0 then return end
    local buf = malloc(0x1000)
    for i = 0, 3 do
        memset(buf, 0, 0x1000)
        local n = syscall.getdents(fd, buf, 0x1000)
        if type(n) ~= "number" or n <= 0 then
            ev("ls_end", string.format(',"dir":%q,"i":%d,"n":%s', dir, i, tostring(n)))
            break
        end
        sendline(string.format('{"probe":"p3","name":"src","c":"dents","dir":%q,"i":%d,"n":%d,"hex":"%s"}',
            dir, i, n, bufhex(buf, n)))
    end
    pcall(syscall.close, fd)
end
ls("/savedata0/lua")
ls("/savedata0/lua/jit")

ev("done")

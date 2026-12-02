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

for _, k in ipairs({"auto_luafile", "TITLE_ID", "version_string", "PLATFORM",
                    "USER_ID", "get_nidpath", "randomized_path"}) do
    local v = _G[k]
    ev("g_" .. k, string.format(',"t":%q,"v":%q', type(v), tostring(v)))
end

local paths = {
    "/savedata0/lua/init.lua",
    "/savedata0/lua/main.lua",
    "/savedata0/lua/jit.lua",
    "/savedata0/lua/lib.lua",
    "/savedata0/lua/util.lua",
    "/savedata0/lua/loader.lua",
    "/savedata0/lua/config.lua",
    "/savedata0/lua/api.lua",
    "/savedata0/lua/syscall.lua",
    "/savedata0/lua/rop.lua",
}
if type(auto_luafile) == "string" then paths[#paths + 1] = auto_luafile end

local function dumpfile(path, maxlen)
    local ok, ex = pcall(file_exists, path)
    ev("exists", string.format(',"path":%q,"ok":%s,"ex":%q', path, tostring(ok), tostring(ex)))
    if not ok or not ex then return end
    local ok2, src = pcall(file_read, path)
    if not ok2 or type(src) ~= "string" then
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

dumpfile("/savedata0/lua/init.lua", 131072)

for i = 2, #paths do
    local ok, ex = pcall(file_exists, paths[i])
    if ok and ex then
        ev("extra_exists", string.format(',"path":%q', paths[i]))
        dumpfile(paths[i], 16384)
    end
end

ev("done")

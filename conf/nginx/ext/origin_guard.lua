-- ============================================================================
-- origin_guard.lua —— 回源鉴权
--
-- 背景：EdgeOne 免费版不再提供回源 IP 段，set_real_ip_from 没有可信网段可用；
--       直接信任 X-Forwarded-For 又会被任意伪造（源站 443 对公网可达）。
--
-- 方案：CDN 侧注入自定义回源头 X-Origin-Token: <随机长串>
--       源站比对成功才采信 EO-Connecting-IP / X-Forwarded-For，写入 $client_ip；
--       失败直接 444，直连扫描不进后端。
--
-- 由 origin_guard.conf 调用：require("origin_guard").run()
-- ============================================================================
local bit  = require "bit"
local bxor = bit.bxor

local _M = {}

local function first_ip(v)
    if not v or v == "" then return nil end
    local ip = v:match("^%s*([^,%s]+)")
    if ip and ip:match("^%d+%.%d+%.%d+%.%d+$") then return ip end
    return nil
end

function _M.run()
    local expected = os.getenv("ORIGIN_TOKEN") or ""
    local got      = ngx.var.http_x_origin_token or ""

    -- 没配令牌：不启用鉴权，保持 remote_addr，避免把自己锁在门外
    if expected == "" then
        ngx.var.client_ip = ngx.var.remote_addr
        return
    end

    -- 定长比较，避免逐字节提前返回的时序差异
    if #got ~= #expected then
        ngx.log(ngx.WARN, "ORIGIN-GUARD reject: bad token length from ", ngx.var.remote_addr)
        return ngx.exit(444)
    end

    local diff = 0
    for i = 1, #expected do
        diff = diff + bxor(string.byte(got, i), string.byte(expected, i))
    end
    if diff ~= 0 then
        ngx.log(ngx.WARN, "ORIGIN-GUARD reject: bad token from ", ngx.var.remote_addr)
        return ngx.exit(444)
    end

    local ip = first_ip(ngx.var.http_eo_connecting_ip)
            or first_ip(ngx.var.http_x_forwarded_for)
    if ip then
        ngx.var.client_ip = ip
    end
end

return _M

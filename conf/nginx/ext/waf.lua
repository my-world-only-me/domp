-- ============================================================
-- waf.lua — WAF 永久黑名单（Redis L2 + shared dict L1）
-- 部署路径：/etc/nginx/ext/waf.lua
-- require 名："waf"（配合 lua_package_path "/etc/nginx/ext/?.lua"）
--
-- 本文件是生产模块的脱敏版：
--   * 去掉了硬编码的 Redis 口令，改为只从环境变量读取
--   * 去掉了真实 IP / 域名，全部下沉到 waf.config.lua
--   * 新增 real_ip() / in_cidrs()，把「取真实 IP」从写死某个 CDN 头里解耦
--
-- ⚠️ 阶段限制
--   log_by_lua* / header_filter / body_filter 禁止 cosocket（含 Redis）。
--   因此提供两个入口：
--     · ban()        —— 允许 cosocket 的阶段（access/content/timer）同步写 Redis
--     · ban_async()  —— 任意阶段安全：立即写 L1 + ngx.timer.at 异步落 Redis
--   在 log 阶段请务必调用 ban_async()。
--
-- 其它设计
--   1. L1 命中即返回，不碰 Redis；负缓存 10s
--   2. Redis 异常 → fail-open，绝不因 WAF 自身故障打死站点
--   3. 永久 = 不设 EXPIRE；临时封禁显式传 ttl
--   4. Hash 存储（reason/scope/ts），存在性判定用 EXISTS（不可用 GET）
-- ============================================================
local redis    = require "resty.redis"
local bit      = require "bit"
local ngx      = ngx
local tonumber = tonumber
local tostring = tostring
local ipairs   = ipairs
local type     = type

local _M = { _VERSION = "1.1.0-domp" }

-- ── 配置（口令只认环境变量，仓库里不留任何默认值）──
local REDIS_HOST  = os.getenv("WAF_REDIS_HOST") or "redis"
local REDIS_PORT  = tonumber(os.getenv("WAF_REDIS_PORT") or "6379")
local REDIS_PASS  = os.getenv("WAF_REDIS_PASS") or ""
local REDIS_DB    = tonumber(os.getenv("WAF_REDIS_DB") or "0")
local TIMEOUT_MS  = 50
local KEY_PREFIX  = "waf:bl:"
local HITS_SUFFIX = ":hits"

local L1          = ngx.shared.waf_black
local L1_POS_TTL  = 60
local L1_NEG_TTL  = 10

-- 当前阶段是否禁止 cosocket
local function cosocket_blocked()
    local ph = ngx.get_phase()
    return ph == "log" or ph == "header_filter" or ph == "body_filter"
end

-- ══════════════════════════════════════════════════════════
-- IP 工具
-- ══════════════════════════════════════════════════════════
local function ip2int(s)
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return ((a * 256 + b) * 256 + c) * 256 + d
end

-- 判断 IP 是否落在 CIDR 列表里（只处理 IPv4；列表里有裸 IP 也支持）
function _M.in_cidrs(ip, list)
    if not ip or not list or #list == 0 then return false end
    local n = ip2int(ip)
    if not n then return false end
    n = bit.tobit(n)

    for _, item in ipairs(list) do
        local net, prefix = item:match("^([%d%.]+)/(%d+)$")
        if net then
            local p = tonumber(prefix)
            local base = ip2int(net)
            if base and p >= 0 and p <= 32 then
                local mask = (p == 0) and 0 or bit.tobit(-1 - (2 ^ (32 - p) - 1))
                if bit.band(n, mask) == bit.band(bit.tobit(base), mask) then
                    return true
                end
            end
        elseif item == ip then
            return true
        end
    end
    return false
end

-- 取客户端真实 IP
--   1. 若 vhost 里 set 了 $client_ip，且被 origin_guard 校验过，优先用它
--      （CDN 回源鉴权模式：token 保密 ⇒ 头可信）
--   2. 否则退回 remote_addr
--
-- 不直接信任 X-Forwarded-For 的原因见 origin_guard.conf 顶部说明。
function _M.real_ip(cfg)
    local c = (cfg and cfg.client_ip) or {}

    local v = c.use_var and ngx.var[c.use_var]
    if v and v ~= "" then return v end

    local remote = ngx.var.remote_addr
    if not c.header or c.header == "" then return remote end
    if not _M.in_cidrs(remote, c.trusted_cidrs) then return remote end

    local key = "http_" .. c.header:lower():gsub("-", "_")
    local hv = ngx.var[key]
    if not hv then return remote end
    local first = hv:match("^%s*([^,%s]+)")
    if first and ip2int(first) then return first end
    return remote
end

-- ══════════════════════════════════════════════════════════
-- 连接管理
--
-- 背景：Docker 内置 DNS(127.0.0.11) 在长期运行容器中会间歇返回
--       "Host not found(3)" / 超时(110)，导致 WAF 查不到 Redis。
--
-- 策略（按顺序降级）：
--   1. 静态 IP 文件  /etc/nginx/ext/redis-ip  —— 部署时写入，绕开 DNS
--   2. 域名解析                                —— 静态文件失效时兜底
--   3. fail-open                               —— 全失败则放行
-- ══════════════════════════════════════════════════════════
local IP_FILE    = "/etc/nginx/ext/redis-ip"
local cached_ip                    -- worker 级 IP 缓存
local dns_warn_at = 0              -- 告警限流时间戳
local last_ip_load = 0             -- 上次读文件时间

-- 读取静态 IP（带 30s 节流，避免每请求都 open 文件）
local function load_ip()
    local now = ngx.now()
    if cached_ip and (now - last_ip_load) < 30 then
        return cached_ip
    end
    last_ip_load = now

    local f = io.open(IP_FILE, "r")
    if f then
        local ip = f:read("*l")
        f:close()
        if ip and ip:match("^%d+%.%d+%.%d+%.%d+$") then
            cached_ip = ip
            return ip
        end
    end
    return cached_ip
end

-- 建立连接：静态 IP 优先，失败回落域名
local function connect_redis(red)
    local ip = load_ip()

    if ip then
        local ok = red:connect(ip, REDIS_PORT)
        if ok then return true end
        cached_ip = nil                    -- IP 失效，下次重读
    end

    local ok, err = red:connect(REDIS_HOST, REDIS_PORT)
    if ok then return true end

    local es = tostring(err)
    if es:find("resolve", 1, true) or es:find("not found", 1, true) then
        local s = ngx.socket.tcp()
        s:settimeout(TIMEOUT_MS)
        s:close()
        ok, err = red:connect(REDIS_HOST, REDIS_PORT)
    end
    return ok, err
end

local function get_redis()
    if cosocket_blocked() then
        return nil, "cosocket disabled in phase " .. ngx.get_phase()
    end

    local red = redis:new()
    red:set_timeouts(TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS)

    local ok, err = connect_redis(red)
    if not ok then
        return nil, "connect: " .. tostring(err)
    end

    if REDIS_PASS ~= "" then
        local aok, aerr = red:auth(REDIS_PASS)
        if not aok then
            red:close()
            return nil, "auth: " .. tostring(aerr)
        end
    end

    if REDIS_DB > 0 then
        red:select(REDIS_DB)
    end
    return red
end

local function release(red)
    if red then
        red:set_keepalive(10000, 100)
    end
end

-- ============================================================
-- 查询是否封禁
--   L1 命中即返回。L1 miss 时：
--     允许 cosocket → 查 Redis 并回填
--     log 阶段       → 仅凭 L1 判断（保守放行，不误杀）
-- ============================================================
function _M.is_blocked(ip)
    if not ip or ip == "" then return false end

    local ck = "bl:" .. ip
    local v = L1:get(ck)
    if v == 1 then return true end
    if v == 0 then return false end

    if cosocket_blocked() then
        -- log 阶段无法查 Redis：不入负缓存，留给 access 阶段去查
        return false
    end

    local red, err = get_redis()
    if not red then
        -- 告警限流：同一 worker 每 60 秒最多 1 条，避免 DNS 抖动刷屏
        local now = ngx.now()
        if now - dns_warn_at > 60 then
            dns_warn_at = now
            ngx.log(ngx.WARN, "WAF redis unavailable (fail-open, throttled): ", err)
        end
        L1:set(ck, 0, L1_NEG_TTL)
        return false
    end

    local res, qerr = red:exists(KEY_PREFIX .. ip)
    release(red)

    if qerr then
        ngx.log(ngx.ERR, "WAF redis exists error (fail-open): ", tostring(qerr))
        L1:set(ck, 0, L1_NEG_TTL)
        return false
    end

    if res == 1 then
        L1:set(ck, 1, L1_POS_TTL)
        return true
    end

    L1:set(ck, 0, L1_NEG_TTL)
    return false
end

-- ============================================================
-- 内部：真正写 Redis（要求 cosocket 可用）
-- ============================================================
local function ban_redis(ip, reason, ttl, scope)
    local key  = KEY_PREFIX .. ip
    local perm = (ttl == nil or ttl <= 0)

    local red, err = get_redis()
    if not red then
        ngx.log(ngx.ERR, "WAF ban L1-only (redis unavailable): ", tostring(err))
        return false
    end

    red:init_pipeline()
    red:hset(key, "reason", reason or "")
    red:hset(key, "scope",  scope  or "")
    red:hset(key, "ts",     tostring(ngx.now()))
    red:incr(key .. HITS_SUFFIX)
    if not perm then
        red:expire(key, ttl)
        red:expire(key .. HITS_SUFFIX, ttl)
    end
    local _, perr = red:commit_pipeline()
    release(red)

    if perr then
        ngx.log(ngx.ERR, "WAF ban pipeline error: ", tostring(perr))
        return false
    end

    -- 日志限流：同一 IP 每小时最多一条（避免刷屏）
    local lock = "banlog:" .. ip
    if L1:add(lock, 1, 3600) then
      ngx.log(ngx.WARN, "WAF BAN ", ip,
            " reason=", reason or "-",
            " ttl=", perm and "permanent" or tostring(ttl))
    end
    return true
end

-- ============================================================
-- 同步封禁（仅 access / content / timer 等阶段调用）
--   ttl = nil/0 → 永久
-- ============================================================
function _M.ban(ip, reason, ttl, scope)
    if not ip or ip == "" then return false end

    local perm = (ttl == nil or ttl <= 0)

    -- ── 去重 ──
    -- 已封禁的 IP 不再重复写 Redis、不再累加 hits。
    -- 原缺陷：known-ip / subnet 命中时每条请求都调用 ban()，
    --        导致同一 IP 被重复 BAN 92 次、hits 虚高到数千。
    if L1:get("bl:" .. ip) == 1 then
        return true
    end

    L1:set("bl:" .. ip, 1, perm and L1_POS_TTL or ttl)

    if cosocket_blocked() then
        return _M.ban_async(ip, reason, ttl, scope)
    end

    return ban_redis(ip, reason, ttl, scope)
end

-- ============================================================
-- 异步封禁（任意阶段安全，含 log_by_lua）
--   立即写 L1（本 worker 生效），timer 里再落 Redis
-- ============================================================
function _M.ban_async(ip, reason, ttl, scope)
    if not ip or ip == "" then return false end

    local perm = (ttl == nil or ttl <= 0)
    L1:set("bl:" .. ip, 1, perm and L1_POS_TTL or ttl)

    -- timer 里 cosocket 可用
    local ok, err = ngx.timer.at(0, function(premature)
        if premature then return end
        ban_redis(ip, reason, ttl, scope)
    end)

    if not ok then
        ngx.log(ngx.ERR, "WAF ban timer failed: ", tostring(err))
        return false
    end
    return true
end

-- ============================================================
-- 解封
-- ============================================================
function _M.unban(ip)
    if not ip or ip == "" then return false end

    L1:delete("bl:" .. ip)
    L1:set("bl:" .. ip, 0, L1_NEG_TTL)

    if cosocket_blocked() then
        ngx.log(ngx.ERR, "WAF unban must not run in ", ngx.get_phase())
        return false
    end

    local red, err = get_redis()
    if not red then
        ngx.log(ngx.ERR, "WAF unban L1-only: ", tostring(err))
        return false
    end

    red:init_pipeline()
    red:del(KEY_PREFIX .. ip)
    red:del(KEY_PREFIX .. ip .. HITS_SUFFIX)
    red:commit_pipeline()
    release(red)

    ngx.log(ngx.WARN, "WAF UNBAN ", ip)
    return true
end

-- ============================================================
-- 预热：Redis → L1（init_worker / timer 调用）
-- ============================================================
function _M.prewarm(limit)
    limit = limit or 5000

    local red, err = get_redis()
    if not red then
        ngx.log(ngx.ERR, "WAF prewarm skipped: ", tostring(err))
        return 0
    end

    local keys, kerr = red:keys(KEY_PREFIX .. "*")
    release(red)

    if kerr or type(keys) ~= "table" then
        return 0
    end

    local n = 0
    for _, k in ipairs(keys) do
        if n >= limit then break end
        if not k:find(HITS_SUFFIX .. "$") then
            local ip = k:sub(#KEY_PREFIX + 1)
            L1:set("bl:" .. ip, 1, L1_POS_TTL)
            n = n + 1
        end
    end

    if n > 0 then
        ngx.log(ngx.WARN, "WAF L1 prewarmed: ", n, " entries")
    end
    return n
end

return _M

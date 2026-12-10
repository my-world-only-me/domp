-- ============================================================================
-- waf.config.lua —— WAF 可调参数（脱敏版）
--
-- 与 waf.lua / waf.conf 配合使用，放在 /etc/nginx/ext/ 下。
--
-- 脱敏说明：
--   原环境的站点名单、CC 阈值、封禁 IP、Redis 口令全部下沉到本文件，
--   仓库里只保留文档网段（RFC 5737）与 example.com 形式，不含任何真实数据。
--   上线前把下面带 ★ 的几项改成自己的，其余保持默认即可。
-- ============================================================================
local _M = {

    -- ── 客户端真实 IP ────────────────────────────────────────────────────
    -- 经过 CDN / 反代时，真实 IP 在哪个头里；直接用 remote_addr 就留空。
    -- ★ 若填了头名（如 "x-forwarded-for"），必须同时填 trusted_cidrs，
    --   否则任何人都能伪造该头绕过封禁。
    client_ip = {
        header = "",
        trusted_cidrs = {
            -- "192.0.2.0/24",     -- 回源节点网段（示例）
            -- "198.51.100.0/24",
        },
    },

    -- ── CC 限速 ─────────────────────────────────────────────────────────
    -- 每 IP 每秒上限（按 host 分别计），默认 30 次/秒
    cc_default = 30,

    -- ★ 站点单独放宽/收紧：host = 每秒次数
    cc_sites = {
        -- ["blog.example.com"] = 60,
        -- ["sale.example.com"] = 120,
    },

    -- ★ 单接口放宽：host + 路径前缀 → 上限（播放器会并发拉多路资源）
    cc_boost = {
        -- { host = "blog.example.com", prefix = "/action/meting-api", limit = 150 },
    },

    -- ── 完全跳过 WAF 的路径（按 $uri 精确匹配）──────────────────────────
    allow_paths = {
        "/error.html",
        "/404.html",
    },

    -- ── 按 host + 前缀放行（健康检查、Webhook、机器回调）─────────────────
    allow_rules = {
        -- { host = "example.com",  prefix = "/api/health" },
        -- { host = "chat.example.com", prefix = "/api/" },
    },

    -- ── 登录回跳豁免 ────────────────────────────────────────────────────
    -- 场景：OIDC / SSO 插件把未登录用户 302 到
    --   /admin/login.php?referer=<authorize URL>
    -- 而下面 cms-probe 规则会把 admin/login 当扫描拦掉。
    -- 只有「路径精确 + 带 referer 参数 + referer 指向本站该路径」才放行。
    login_exempt = {
        path = "/admin/login.php",
        referer_contains = "/oidc/authorize",
    },

    -- ── 已知恶意来源（★ 空表，上线后按实际日志填）──────────────────────
    -- 精确 IP
    block_ips = {},
    -- 前缀匹配，写 "203.0.113." 即封该 /24（注意结尾的点）
    block_prefixes = {},
    -- 更严格的限速网段（每 IP 每秒 strict_limit 次）
    strict_prefixes = {},
    strict_limit = 10,

    -- ── 空 UA 限制 ──────────────────────────────────────────────────────
    -- 无 UA / "-" / "Mozilla/5.0" 的请求每秒超过该值就 429
    empty_ua_max = 3,

    -- ── 扫描计数自动封禁 ────────────────────────────────────────────────
    scan = {
        threshold = 10,       -- 窗口内 403/404 次数
        window = 120,         -- 统计窗口（秒）
        ban_window = 3600,    -- 同一 IP 的封禁日志去重窗口
    },

    -- ── 大文件区（跳过 WAF 与扫描计数）──────────────────────────────────
    files_prefix = "/files/",
    files_api_prefix = "/files/api/",
    files_api_max = 50,       -- 该接口每秒上限

    -- ── 静态资源后缀（不计入 CC）────────────────────────────────────────
    static_ext = [[\.(js|mjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|zip|7z|rar|gz|br)$]],

    -- ── 日志去重 ────────────────────────────────────────────────────────
    banlog_ttl = 3600,        -- 同一 IP 被封禁日志的间隔
}

return _M

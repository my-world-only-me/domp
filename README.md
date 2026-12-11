# domp

Docker + OpenResty + PHP-FPM + MariaDB/PostgreSQL + Redis 的一体化 LNMP 环境。

仓库里的配置是**按实际部署重新编写的示例**：域名统一 `example.com`、网段用 RFC 5737
文档地址、口令全为占位符，不含任何真实数据。

## 架构

```
公网 443 ──► stream 层（按 SNI 分流，ssl_preread）
               ├─ example.com / blog.example.com ──► 127.0.0.1:8443 ──► vhost ──► php_fpm
               ├─ smtp/imap/pop.example.com     ──► 127.0.0.1:1465/1993/1995（mail 模块）
               └─ 未知域名 / 直连 IP             ──► 127.0.0.1:1443（诱饵证书）

vhost ──► WAF（access 阶段拦截 + log 阶段扫描计数自动封禁）
      ──► Redis（黑名单 L2 / 计数器）
```

关键点：站点只监听内网 `8443`，公网 443 由 stream 层接管。这样同一 IP 能同时跑
HTTPS 站点与邮件协议，扫描器直连 IP 只会拿到诱饵证书。

## 目录

```
docker-compose.yml          # 编排：openresty / php / mariadb / postgres / redis
.env.example                # 环境变量样例（复制为 .env）
conf/
  nginx.conf                # stream + http 主配置（WAF 字典与预热在这里）
  nginx/ext/                # ssl / header / proxy / page / waf / mtls
  nginx/stream/main.conf    # SNI → 后端映射
  nginx/upstream/app.conf   # 后端 upstream（必须先于 vhost 加载）
  nginx/cert/               # 证书（不入库，见目录内 README）
  vhost/                    # 站点示例（含 mTLS 示例）
  php/                      # Dockerfile / php.ini / www.conf
  mariadb/my.cnf
  postgres/init/            # 首次初始化 SQL
  redis/redis.conf
opt/
  mtls/                     # 私有 CA 与客户端证书签发脚本
  backup/db-backup.sh       # 数据库备份（MariaDB / PostgreSQL，口令走环境变量）
```

## 快速开始

```bash
cp .env.example .env && vim .env        # 改口令、DATABASE_URL

# 数据目录要先建好并给对属主，否则容器起不来
mkdir -p data/{mariadb,postgres,redis} logs/{nginx,php} www
chown -R 999:999 data/mariadb data/postgres

# 二选一
docker compose --profile mariadb up -d
docker compose --profile pgsql   up -d

docker compose ps
```

## 数据库：MariaDB 与 PostgreSQL 二选一

| | MariaDB | PostgreSQL |
|---|---|---|
| profile | `mariadb` | `pgsql` |
| 镜像 | `mariadb:11.4` | `postgres:16-alpine` |
| 数据目录 | `./data/mariadb` | `./data/postgres` |
| 端口 | `127.0.0.1:3306` | `127.0.0.1:5432` |
| PHP 扩展 | `pdo_mysql` | `pdo_pgsql` / `pgsql` |

两个驱动都编进了 `conf/php/Dockerfile`，切换只需改 `.env` 的 `COMPOSE_PROFILES`
和 `DATABASE_URL`，**不用重建镜像**。PostgreSQL 首次初始化会执行
`conf/postgres/init/*.sql`（默认装 `pg_trgm` / `citext` / `uuid-ossp`）。

> 注意：`init` 只在数据目录为空时执行一次，之后改 SQL 需要手工执行或重建数据目录。

## WAF

三件套都在 `conf/nginx/ext/`：

| 文件 | 作用 |
|---|---|
| `waf.conf` | access 阶段规则 + log 阶段扫描计数自动封禁 |
| `waf.lua` | 黑名单存储（L1 shared dict + L2 Redis），`ban` / `unban` / `prewarm` |
| `wafcfg.lua` | 全部可调参数（站点限速、放行名单、封禁网段、扫描阈值） |

默认 `WAF_MODE=monitor`，只记日志不拦截。观察一周、确认没有误杀后再改 `block`。

要点：

- 命中只加分，累计到阈值才处置，避免单条弱规则误杀；
- Redis 不可用时 **fail-open**，WAF 自身故障不会打死站点；
- `log_by_lua` 阶段禁止 cosocket，自动封禁走 `ban_async()`；
- 大文件上传的 location 用 `set $waf_skip 1;` 跳过 body 扫描。

## mTLS

```bash
./opt/mtls/gen-ca.sh                        # 建私有 CA（只跑一次）
./opt/mtls/gen-server.sh mtls.example.com   # 服务端证书（带 SAN）
./opt/mtls/gen-client.sh alice              # 客户端证书 + p12
./opt/mtls/list.sh                          # 查看已签发与吊销状态
./opt/mtls/revoke.sh alice                  # 吊销并重生成 CRL
```

拷贝 `conf/vhost/example.com_mtls.conf.example` 去掉后缀、改域名即可启用，
受保护路径靠 `if ($mtls_state != "ok")` 强制校验。

> `ssl_verify_client optional` 会让浏览器弹证书选择框，所以只在该站点开启。
> 不想打扰前台访客可以用「双端口」：8443 公开、9443 强制 `on`，stream 层再加一条映射。

## 真实客户端 IP：回源鉴权（替代回源网段）

EdgeOne 免费版已不再提供回源 IP 段，所以 `set_real_ip_from` 这条路走不通
（没有可信网段＝信任任何人）。改用**回源令牌**：

1. CDN 控制台给回源请求加自定义头：`X-Origin-Token: <openssl rand -hex 32>`
2. 源站 `ORIGIN_TOKEN` 填同一个值（`.env`）
3. `conf/nginx/ext/origin_guard.conf` 在 access 阶段校验：
   - 不匹配 → `444` 直接断连，扫描器和直连 IP 进不来
   - 匹配 → 从 `EO-Connecting-IP` / `X-Forwarded-For` 取第一跳，写入 `$client_ip`
4. WAF、限速、访问日志统一读 `$client_ip`

信任链变成「令牌保密 ⇒ 头可信」，与 IP 列表无关，CDN 换节点也不用维护。

> 令牌没配时 `origin_guard` 会放行并退回 `remote_addr`，避免把自己锁在门外；
> 但**上线务必配上**，否则直连流量又回到「可伪造 IP」的状态。

## 数据库备份

```bash
# 口令从环境变量传入，脚本里没有任何默认密码
DB_KIND=mysql    DB_NAME=app DB_USER=app DB_PASSWORD="$(grep '^MARIADB_PASSWORD=' .env | cut -d= -f2-)" \
  ./opt/backup/db-backup.sh

DB_KIND=postgres DB_NAME=app DB_USER=app DB_PASSWORD="$(grep '^POSTGRES_PASSWORD=' .env | cut -d= -f2-)" \
  ./opt/backup/db-backup.sh
```

只做「导出 + 压缩 + 本地轮转」（默认保留 7 天），上传对象存储自己接
（`ossutil` / `rclone` 一行就够），避免脚本绑死某家云。

## 安全审查：本次修掉的四处问题

| # | 问题 | 影响 | 处理 |
|---|---|---|---|
| 1 | 信任任意来源的转发头（`set_real_ip_from 0.0.0.0/0`） | 伪造 `X-Forwarded-For` 即可绕过 IP 封禁与 CC 限速 | 改为回源令牌校验，直连 444 |
| 2 | WAF 里硬编码 Redis 明文口令 | 口令随代码外泄 | 只从环境变量读，仓库无默认值 |
| 3 | `waf.conf` 带 UTF-8 BOM | nginx 启动报 `unknown directive "﻿#"` | 全仓库校验并去除 BOM |
| 4 | `upstream` 在 vhost 之后加载 | `no port in upstream`，配置起不来 | upstream 先于 `conf.d` 加载 |

## 验证

改完 nginx 配置后，用目标镜像跑一次语法检查（不碰生产容器）：

```bash
docker run --rm --network none --add-host host.docker.internal:127.0.0.1 \
  -v "$PWD/conf:/src:ro" ghcr.io/example/openresty-mail:latest sh -c '
    mkdir -p /etc/nginx/{conf.d,ext,stream,upstream,cert,var}
    cp -r /src/vhost/. /etc/nginx/conf.d/;  cp -r /src/nginx/ext/. /etc/nginx/ext/
    cp -r /src/nginx/stream/. /etc/nginx/stream/; cp -r /src/nginx/upstream/. /etc/nginx/upstream/
    cp -r /src/nginx/cert/. /etc/nginx/cert/; cp /src/nginx.conf /etc/nginx/nginx.conf
    nginx -t -c /etc/nginx/nginx.conf
  '
```

## 迁移提示

老模板的 `etc/nginx/conf.d/...` 结构已替换为 `conf/...`（与线上一致）。
从旧结构迁移时注意三处：`etc/nginx/conf.d/ext/` → `conf/nginx/ext/`、
`etc/php/` → `conf/php/`、`etc/nginx/conf.d/vhost/` → `conf/vhost/`。

## License

见 [LICENSE](LICENSE)。

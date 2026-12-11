#!/usr/bin/env bash
# ============================================================================
# db-backup.sh —— 数据库备份（MariaDB / PostgreSQL 都支持）
#
# 替代原模板里的 backup.sh（那个脚本硬编码了 zip 口令 123456、依赖腾讯云
# coscmd、只支持 MySQL），本脚本：
#   * 口令全部来自环境变量，仓库里不留任何默认密码
#   * 同时支持 mysqldump 与 pg_dump
#   * 只做「导出 + 压缩 + 本地轮转」，上传交给你自己选的对象存储工具
#
# 用法：
#   DB_KIND=mysql    ./db-backup.sh
#   DB_KIND=postgres ./db-backup.sh
#
# 可用环境变量：
#   DB_KIND         mysql | postgres（默认 mysql）
#   DB_CONTAINER    docker 容器名（默认 mariadb / postgres）
#   DB_NAME         库名（必填）
#   DB_USER         用户名（必填）
#   DB_PASSWORD     口令（必填，建议从 .env 注入）
#   BACKUP_DIR      输出目录（默认 /data/backup/db）
#   KEEP_DAYS       本地保留天数（默认 7）
# ============================================================================
set -Eeuo pipefail
umask 077

DB_KIND=${DB_KIND:-mysql}
DB_NAME=${DB_NAME:?请设置 DB_NAME}
DB_USER=${DB_USER:?请设置 DB_USER}
DB_PASSWORD=${DB_PASSWORD:?请设置 DB_PASSWORD}
BACKUP_DIR=${BACKUP_DIR:-/data/backup/db}
KEEP_DAYS=${KEEP_DAYS:-7}

case "$DB_KIND" in
    mysql)    DB_CONTAINER=${DB_CONTAINER:-mariadb} ;;
    postgres) DB_CONTAINER=${DB_CONTAINER:-postgres} ;;
    *)        echo "DB_KIND 只支持 mysql / postgres" >&2; exit 2 ;;
esac

command -v docker >/dev/null || { echo "找不到 docker" >&2; exit 2; }
mkdir -p "$BACKUP_DIR"

TS=$(date +%Y%m%d-%H%M%S)
OUT="$BACKUP_DIR/${DB_NAME}_${DB_KIND}_${TS}.sql.gz"

echo "[$(date +%H:%M:%S)] 备份 $DB_KIND/$DB_NAME <- $DB_CONTAINER"

if [ "$DB_KIND" = "mysql" ]; then
    # --single-transaction：不锁表，得到一致性快照
    docker exec -e MYSQL_PWD="$DB_PASSWORD" "$DB_CONTAINER" \
        mariadb-dump -u"$DB_USER" --single-transaction --quick \
        --routines --triggers --events --default-character-set=utf8mb4 \
        --databases "$DB_NAME" | gzip -9 > "$OUT"
else
    # -Fc：自定义格式，可用 pg_restore 选择性恢复
    docker exec -e PGPASSWORD="$DB_PASSWORD" "$DB_CONTAINER" \
        pg_dump -U "$DB_USER" -Fc "$DB_NAME" > "${OUT%.gz}"
    gzip -9 "${OUT%.gz}"
fi

[ -s "$OUT" ] || { echo "备份文件为空，失败" >&2; exit 1; }
echo "  -> $OUT ($(du -h "$OUT" | cut -f1))"

# 本地轮转
find "$BACKUP_DIR" -name "*_${DB_KIND}_*.sql.gz" -mtime "+$KEEP_DAYS" -print -delete 2>/dev/null || true
echo "完成；保留最近 ${KEEP_DAYS} 天"

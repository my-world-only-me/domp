# PHP-FPM 本地构建镜像（示例）
# 同时装 MySQL 与 PostgreSQL 驱动，方便在用 profile 切换数据库时不用重建镜像
ARG PHP_VERSION=8.2
FROM php:${PHP_VERSION}-fpm-alpine

ARG TZ=Asia/Shanghai
ENV TZ=${TZ}

# 构建依赖 + 运行期库一起装，镜像层数少一点
RUN apk add --no-cache --virtual .build-deps \
        $PHPIZE_DEPS autoconf linux-headers \
        postgresql-dev oniguruma-dev libzip-dev libpng-dev jpeg-dev freetype-dev \
        icu-dev imagemagick-dev \
    && apk add --no-cache \
        postgresql-libs oniguruma libzip libpng jpeg freetype icu imagemagick \
    && docker-php-ext-configure gd --with-freetype --with-jpeg \
    && docker-php-ext-install -j"$(nproc)" \
        pdo_mysql mysqli \
        pdo_pgsql pgsql \
        gd zip mbstring exif opcache intl bcmath \
    && pecl install redis imagick \
    && docker-php-ext-enable redis imagick \
    && apk del .build-deps \
    && rm -rf /tmp/pear /var/cache/apk/*

# 健康检查：fpm 是否在监听
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD php -r 'exit(@fsockopen("127.0.0.1", 9000) ? 0 : 1);'

CMD ["php-fpm", "-F"]

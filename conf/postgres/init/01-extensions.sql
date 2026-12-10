-- PostgreSQL 初始化脚本（示例）
--
-- 放在 conf/postgres/init/ 下，容器**首次**初始化数据目录时按文件名顺序执行一次。
-- 之后再改这里不会重跑，需要手工执行或重建数据目录。

-- 常用的检索扩展：模糊匹配 / 大小写不敏感文本 / UUID
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 时区与字符集（数据库默认已在 POSTGRES_DB 创建时指定）
ALTER DATABASE app SET timezone TO 'Asia/Shanghai';

-- 业务库建议单独建角色，不要直接用超级用户跑应用
-- CREATE ROLE app_user LOGIN PASSWORD 'change-me';
-- GRANT CONNECT ON DATABASE app TO app_user;
-- GRANT USAGE ON SCHEMA public TO app_user;

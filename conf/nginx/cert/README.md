# 证书目录

仓库里**不存放任何证书或私钥**，这里只说明该放什么。

| 文件 | 用途 | 生成方式 |
|---|---|---|
| `example.com.crt` / `.key` | 站点证书 | 自己的 CA / ACME（certbot、certimate 等） |
| `options-ssl-nginx.conf` | TLS 公共参数 | 仓库自带，可自行调整 |
| `decoy.crt` / `.key` | 默认站点诱饵证书 | 自签即可，见下 |
| `mtls/ca.crt` | 私有 CA 根证书 | `./opt/mtls/gen-ca.sh` |
| `mtls/crl.pem` | 吊销列表 | `./opt/mtls/revoke.sh` 会自动更新 |

自签诱饵证书：

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -subj "/CN=decoy.invalid" \
  -keyout conf/nginx/cert/decoy.key -out conf/nginx/cert/decoy.crt
```

权限要求：`.key` 一律 `chmod 600`，属主为运行容器的用户（默认 root）。

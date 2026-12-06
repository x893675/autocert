# autocert

用 ACME DNS-01 申请和续期 HTTPS 证书，把私钥和证书写到磁盘。进程提供一个页面和 HTTP API，页面嵌在同一个二进制里。

默认向 ZeroSSL 申请证书。域名在页面上添加或删除，添加后立即签发，到期前 30 天用同一把私钥续期。

## Docker

在仓库根目录构建，在 `cert/` 目录启动。把下面这些变量写进 `cert/.env`：

```sh
API_KEY=
ACME_EMAIL=
ACME_EAB_KID=
ACME_EAB_HMAC_KEY=
ALIDNS_DOMAIN=
ALIBABA_CLOUD_ACCESS_KEY_ID=
ALIBABA_CLOUD_ACCESS_KEY_SECRET=
```

`API_KEY` 是打开页面时要填写的访问密钥。`ALIDNS_DOMAIN` 是阿里云上的域名区域，要签发的名字必须落在这个区域里。镜像里已经带了 `deploy/dns-hook.py`。

```sh
cd cert
docker compose --env-file .env up --build
```

页面在 `http://<主机>:8080`。证书和账号密钥在数据卷 `/data` 里。

也可以只构建镜像：

```sh
docker build -f cert/Dockerfile -t autocert .
```

## 本地运行

需要 Rust 1.94。

```sh
API_KEY='自己定的一串密钥' \
ACME_EMAIL='acme@example.com' \
ACME_EAB_KID='...' \
ACME_EAB_HMAC_KEY='...' \
DNS_PROVIDER=exec \
DNS_HOOK=deploy/dns-hook.py \
ALIDNS_DOMAIN=example.com \
ALIBABA_CLOUD_ACCESS_KEY_ID='...' \
ALIBABA_CLOUD_ACCESS_KEY_SECRET='...' \
cargo run -p autocert
```

用 Cloudflare 时改成 `DNS_PROVIDER=cloudflare`，并设置 `CLOUDFLARE_ZONE_ID` 和 `CLOUDFLARE_API_TOKEN`。

没有 `ACME_ACCOUNT_KEY_JWK` 时，第一次启动会在状态目录生成 `account.jwk`。换机器继续用同一个 ZeroSSL 账号时，把这个文件或对应的环境变量带上。`autocert account-key` 可以另打印一把新的账号密钥。

## 页面

打开后填入 `API_KEY`。然后可以：

- 添加 `example.com` 或 `*.example.com`，随即开始签发
- 对已有域名立即重新签发
- 下载完整链或私钥
- 删除域名及其私钥和证书

`*.example.com` 只覆盖下一级子域名，不包含裸域 `example.com`，这两个要各加一次。

## 磁盘布局

默认目录是 `./certs`，容器里是 `/data`。

```text
certs/
  account.jwk
  example.com/
    private-key.pem
    certificate.pem
    chain.pem
    fullchain.pem
  _wildcard_.example.com/
```

## API

除了页面本身，请求都要带 `Authorization: Bearer <API_KEY>`。

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| `GET` | `/api/domains` | 列出域名和状态 |
| `POST` | `/api/domains` | `{"domain":"example.com"}`，添加并签发 |
| `POST` | `/api/domains/issue` | `{"domain":"example.com"}`，立即重新签发 |
| `POST` | `/api/domains/remove` | `{"domain":"example.com"}`，删除域名和文件 |
| `GET` | `/api/files?domain=example.com&which=fullchain` | 下载证书或私钥 |

`which` 可以是 `fullchain`、`certificate`、`chain`、`private-key`。

## 配置

环境变量和同名的长参数都可以用。

| 变量 | 默认 | 作用 |
| --- | --- | --- |
| `API_KEY` | | 页面和 API 的访问密钥 |
| `LISTEN` | `0.0.0.0:8080` | 监听地址 |
| `STATE_DIR` | `certs` | 私钥、证书和账号密钥的目录 |
| `DOMAINS` | | 启动时预先加入的域名，逗号分隔 |
| `ACME_URL` | ZeroSSL DV90 | ACME 目录地址 |
| `ACME_EMAIL` | | 账号联系邮箱 |
| `ACME_EAB_KID` | | ZeroSSL 外部账号绑定 |
| `ACME_EAB_HMAC_KEY` | | ZeroSSL 外部账号绑定 |
| `ACME_ACCOUNT_KEY_JWK` | | 已有的 P-256 账号私钥 |
| `DNS_PROVIDER` | `cloudflare` | `cloudflare`、`exec` 或 `challtestsrv` |
| `DNS_HOOK` | | `exec` 时执行的程序：`<hook> create\|delete <name> <value>` |
| `CLOUDFLARE_ZONE_ID` | | Cloudflare 区域 |
| `CLOUDFLARE_API_TOKEN` | | 可编辑该区域 DNS 的令牌 |
| `ACME_DNS_PROPAGATION_TIMEOUT_MS` | `10000` | 等待公网解析看到 TXT 记录 |
| `RENEW_BEFORE_DAYS` | `30` | 到期前多少天续期 |
| `RUST_LOG` | `info` | 日志过滤，例如 `autocert=debug` |

签发失败时，临时错误会退避重试一天，其余错误失败后隔一小时再试。日志目标是 `autocert`。

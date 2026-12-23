# mac-rsa-trusted-platform-module

本机离线授权签发工具，采用 RSA-3072 + SHA256withRSA 数字签名，按 MAC 白名单和北京时间有效期生成 `license.lic`。仅作为开发端工具使用，不部署到线上。

## 目录结构

```text
license/
├── keys/
│   ├── license-private.der   私钥，仅本机保管（权限 600）
│   └── license-public.der    公钥，复制到业务项目 src/main/resources/
└── output/
    └── license.lic           授权文件，部署时放到业务 JAR 同目录
```

`license/` 已加入 `.gitignore`，避免私钥误提交。

## 配置说明

配置文件为 `src/main/resources/application.yml` 与 `application-dev.yml`。

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `license.version` | `v1` | 协议版本，生成 `license-<version>` 标识，需与业务项目保持一致 |
| `license.key-dir` | `./license/keys` | 密钥读写目录，工作目录为项目根目录 |
| `license.output` | `./license/output/license.lic` | 生成的授权文件路径 |

```yaml
license:
  version: v1
  key-dir: ./license/keys
  output: ./license/output/license.lic
```

## 使用说明

1. 在 IDEA 或终端启动签发服务，默认使用 `dev` 配置。
2. 调用接口签发授权文件，请求为 JSON，不支持未知字段。
3. 将 `license/output/license.lic` 放到业务 JAR 同目录（IDEA 运行时放业务项目根目录）。
4. 启动业务项目验证授权。

### 请求字段

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `macAddresses` | string[] | 是 | 授权 MAC 白名单，至少一项，任一网卡命中即通过；支持 `:`、`-` 或无分隔符 |
| `expireDate` | string | 否 | 留空永久有效；`yyyy-MM-dd` 表示北京时间当天全天有效；`yyyy-MM-dd HH:mm:ss` 表示从该时刻起失效 |

### 接口

#### 1. 全部重新生成

```http
POST http://127.0.0.1:18081/license/regenerate
Content-Type: application/json
```

重新生成密钥对和授权文件。旧文件会备份到 `license/keys/backup-*`。业务端必须同步替换 `license-public.der` 并重新打包 JAR，同时替换 `license.lic`。

```json
{
  "macAddresses": ["4c:ea:41:60:a0:da", "5e:91:cb:71:8f:4f"],
  "expireDate": ""
}
```

#### 2. 仅更新授权文件

```http
POST http://127.0.0.1:18081/license/renew
Content-Type: application/json
```

使用现有密钥对重新签发，只覆盖 `license.lic`，不更换密钥。业务端只需替换 `license.lic`，无需重新打包。密钥缺失或不完整时返回 `409`，避免误换密钥。

```json
{
  "macAddresses": ["4c:ea:41:60:a0:da"],
  "expireDate": "2027-12-31 18:00:00"
}
```

### 返回

| 状态码 | 含义 |
|---|---|
| `200` | 返回生成结果，例如 `密钥和授权已生成，有效期为 永久` |
| `400` | 参数错误，如 MAC 格式无效、到期时间已过或格式错误 |
| `409` | 密钥状态异常、签名自验失败或授权路径无效 |

## 业务端校验

- 业务项目 `xsszdn-end` 配置 `license.version: v1`，公钥内置在 `src/main/resources/license-public.der`。
- 启动前强制校验协议版本、签名、MAC 和有效期；过期拒绝启动并提示到期时间，其他失败统一提示，不暴露具体原因。
- 运行中每小时整点复验，秒级授权到期时刻额外复验；失效仅记录 WARN 日志，服务继续运行。
- 替换有效授权后，重启立即生效，运行中则等待下一次复验。
# 事件上报服务端（`report-server/`）

Python 标准库（无第三方依赖）单文件服务 + SQLite，用于接收加固运行时（桌面 `EventReporter` / Android `HardenChecks`）
在 `enforce` 模式下发出的 JSON 事件。

```bash
cd report-server
python report_server.py --host 0.0.0.0 --port 50624 --db events.db \
  --secret "$HARDEN_REPORT_SECRET"      # 或 --allow-unsigned 仅用于本地联调
python report_cli.py --db events.db stats|tail|export|prune --days 30
```

## 请求契约

```
POST /event
Content-Type: application/json
X-Harden-Timestamp: <unix epoch milliseconds>
X-Harden-Signature: hex(HMAC-SHA256(secret, "<timestamp>\n<body>"))
```

- body ≤ 64 KB；`platform` 必填（`jvm` / `android`），`signals` 至多 64 条，事件含唯一 `nonce`（UUID）；
- `X-Harden-Timestamp` 必须在服务端 ±300s 时间窗内；
- `X-Harden-Signature` 在配置 `--secret` 时必填并校验，`--allow-unsigned` 仅用于本地联调，正式部署必须给 `--secret`；
- `nonce` 已出现过则 409（防重放），即使签名有效也拒绝。

| 响应 | 含义 |
|---|---|
| `200 {"status":"accepted","id":<n>}` | 验签通过、nonce 未重放、schema 合法，已写入 SQLite |
| `400` | 非法 JSON / schema（缺 `platform`、`signals` 非数组或超过 64 条、缺 `nonce` 等） |
| `401` | 缺签名 / 签名错误 / 时间戳超出允许偏差 |
| `409` | nonce 重放 |
| `413` | body 超过 64 KB |
| `GET /health` | 存活探针 |

事件示例（实际字段由运行时产生）：

```json
{
  "time": "2026-12-19T06:00:00Z",
  "nonce": "3f2c1d0e-6a0b-4f4e-9d0e-1a2b3c4d5e6f",
  "platform": "android",
  "pid": 12345,
  "signals": ["maps-hit:frida"]
}
```

## 聚合 CLI（`report_cli.py`）

- `stats`：按平台 / 信号聚合计数；
- `tail`：最近事件；
- `export`：JSONL 导出；
- `prune --days N`：清理旧事件与过期 nonce。

## 单元测试

`python -m unittest -v test_report_server`（8 例，见 `test_report_server.py`）：

- 有效签名入库与聚合、错签 401、缺签 401、过期时间戳 401、nonce 重放 409、非法 schema/JSON 400、signals 聚合、
  以及 `--allow-unsigned` 模式。

## 与运行时/插件的衔接

- 桌面/Android 构建时传入 `--report-url <url>`（插件：`reportUrl`），配置 `--report-secret`（插件：`reportSecret`）或
  环境变量 `HARDEN_REPORT_SECRET` 后，运行时会用该 secret 对 `timestamp + "\n" + body` 做 HMAC-SHA256 并加
  `X-Harden-Timestamp` / `X-Harden-Signature`；
- 未配置 `reportSecret` 时事件不带签名（需要服务端 `--allow-unsigned` 才接收）；
- 隐私最小化：`maps-hit` 只含命中 token，`xposed-stack` 只含固定 token，不包含 maps 整行路径或类名。

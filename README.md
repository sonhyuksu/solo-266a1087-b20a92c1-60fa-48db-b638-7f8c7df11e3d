# 网关换证验收服务

安装脚本把新叶证书写到网关磁盘后，网关进程可能还没 reload，TLS 握手仍出示旧证书。
本服务把一次换证按**批次 → 网关 → 尝试号 → 两类回执**登记下来，回答三个问题：

1. 每台网关最新一次尝试的**落盘指纹**和 **TLS 握手指纹**分别是多少、缺哪份；
2. 哪份指纹与值班员登记的**目标叶证书**不一致；
3. 值班员带着查询到的尝试号确认后，整批是否可以**封存**。

所有状态存进一个 SQLite 文件（Compose 下为命名卷 `/data`），服务/容器重启后可继续验收。

同一服务仍保留原有的离线证书链覆盖检查 `POST /check`（见文末）。

---

## 一键启动（Docker Compose）

```bash
docker compose up --build
# 服务监听 http://localhost:8000 ，交互式文档见 /docs
```

SQLite 文件落在命名卷 `acceptance-data` 内的 `/data/acceptance.db`，重建容器数据不丢。
健康检查走 `GET /healthz`（另有别名 `/health`）。

本地开发：

```bash
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
pytest                       # 37 个测试（原有链检查 13 + 换证验收 24）
python scripts/acceptance_demo.py   # 另开终端，对运行中的服务跑端到端自检
```

数据库路径可用环境变量覆盖，按优先级识别：
`ACCEPTANCE_DB_PATH`、`APP_DB_PATH`、`DB_PATH`、`DB_FILE`、`SQLITE_DB`、`SQLITE_PATH`、
`DATABASE_URL`（支持 `sqlite:////绝对路径`、`sqlite:///相对路径`、`:memory:`）。
不带任何变量时默认 `data/acceptance.db`。

---

## 验收工作流与接口

规范路径如下；此外所有路径都同时挂在 `/api`、`/api/v1` 前缀下，并提供单复数等常见别名
（例如 `POST /receipts/tls`、`POST /inspections`、`POST /batches/{id}/seal` 均可）。
字段名兼容 snake_case / camelCase / kebab-case 与常见缩写。

### 1. 值班员按批次登记网关和目标叶证书 PEM

`POST /batches`

```bash
curl -s localhost:8000/batches -H 'Content-Type: application/json' -d '{
  "batch_id": "2026-11-26-window-a",
  "gateways": [
    {"gateway_id": "gw-east-1", "target_pem": "-----BEGIN CERTIFICATE-----\n..."},
    {"gateway_id": "gw-east-2", "target_pem": "-----BEGIN CERTIFICATE-----\n..."}
  ]
}'
```

- 服务端从 PEM（第一张证书）计算目标指纹：`sha256(DER)` 的 64 位小写 hex，
  与 `cryptography` 的 `cert.fingerprint(SHA256()).hex()`、
  `openssl x509 -noout -fingerprint -sha256`（去冒号、小写）一致。
- 也允许直接给 `target_fingerprint`（可带 `sha256:` 前缀或冒号分隔的大写形式）。
- 批次号可省略，服务端生成；重复 `batch_id` 返回 `409 batch_exists`。
- 也可 `POST /batches/{batch_id}/gateways` 追加网关（批次不存在时自动建批）。

### 2. 每次 reload 前给网关领一个新尝试号

`POST /batches/{batch_id}/gateways/{gateway_id}/attempts`

```json
{"attempt_number": 3, "attempt": 3, "latest_attempt": 3, "attempt_id": 3}
```

尝试号按网关从 **1** 开始单调递增，SQLite 事务内 `MAX(n)+1`，并发领号不重号。
批次封存后再领号返回 `409 batch_sealed`。

扁平写法同样可用：`POST /gateways/{gateway_id}/attempts`（body 带 `batch_id`）、
`POST /attempts`、`POST /reloads`。

### 3. 两类回执（都带尝试号，可乱序）

| 上报方 | 含义 | 规范路径 | 类型词 `type` |
| --- | --- | --- | --- |
| 安装脚本 | 落盘叶证书指纹 | `POST /receipts/installed` | `installed`（别名 `disk`/`install`/`on_disk`） |
| 巡检 | TLS 握手收到的叶证书指纹 | `POST /receipts/handshake` | `handshake`（别名 `tls`/`inspection`/`probe`） |

也支持统一入口 `POST /receipts`，用 `type`/`kind` 区分：

```bash
curl -s localhost:8000/receipts/installed -H 'Content-Type: application/json' -d '{
  "batch_id": "2026-11-26-window-a",
  "gateway_id": "gw-east-1",
  "attempt_number": 3,
  "fingerprint": "ab12..."
}'
```

回执语义：

- **可乱序**：握手回执先到、落盘回执后到都可以；
- **原样重传照收**：同尝试号 + 同类型 + 同指纹重复上报返回 `200`，
  响应里 `"duplicate": true`（`replayed`/`idempotent` 同义）；
- **改值即冲突**：同尝试号 + 同类型但指纹与已存值不同，返回
  `409 receipt_conflict`，体里带 `existing_fingerprint` 与 `submitted_fingerprint`。
  更正只能靠领下一个尝试号；
- 指纹接受 64 位 hex、冒号分隔大写、`sha256:` 前缀以及 base64 形式；无法识别返回 `422`；
- 给从未领过的尝试号报回执返回 `404 attempt_not_found`。

### 4. 查询：最新尝试号、缺哪份、哪份不符

`GET /batches/{batch_id}`（别名 `/batches/{id}/status`、`/batches/{id}/acceptance`、
`/acceptance/{id}`、`/batches/{id}/report`）

每台网关给出（字段有多个同义别名，只列主要的）：

```json
{
  "gateway_id": "gw-east-1",
  "latest_attempt": 3,
  "target_fingerprint": "9f3c…",
  "installed": {
    "fingerprint": "9f3c…", "matches_target": true, "present": true
  },
  "handshake": {
    "fingerprint": "11aa…", "matches_target": false, "present": true
  },
  "missing": [],
  "mismatched": ["handshake"],
  "mismatch_details": [
    {"kind": "handshake", "reported_fingerprint": "11aa…", "target_fingerprint": "9f3c…"}
  ],
  "ready": false,
  "status": "fingerprint_mismatch"
}
```

- `missing`：最新尝试里**还没收到**的回执类型（`installed` / `handshake`）；
- `mismatched`：已收到但指纹 ≠ 目标的类型；
- `ready`（同义 `qualified`/`accepted`/`passed`）= 有最新尝试且两份回执齐全且都匹配；
- **只用最新尝试的回执判定**；旧尝试的回执即使齐全也不再影响 `ready`；
- 批次对象还带 `latest_attempts: {网关: 最新尝试号}`、`can_seal`、
  `not_ready_gateways`、`sealed`、`status: open|sealed`。

### 5. 值班员带上查到的尝试号确认 → 封存整批

`POST /batches/{batch_id}/acceptance`
（别名 `/accept`、`/confirm`、`/seal`、`/finalize`）

请求体把查询到的尝试号带回，支持映射或列表两种形状：

```json
{"attempts": {"gw-east-1": 3, "gw-east-2": 3}}
```

```json
{"gateways": [
  {"gateway_id": "gw-east-1", "attempt_number": 3},
  {"gateway_id": "gw-east-2", "attempt_number": 3}
]}
```

封存是单事务的乐观校验，必须**所有**网关同时满足：

1. 请求中带来的尝试号仍等于数据库里该网关的最新尝试号
   （查询后若又领了新号 → `409 attempt_changed`，返回 `stale` 和最新号，要求重新查询核对）；
2. 最新尝试的落盘、握手两份回执都在，且指纹都与目标匹配
   （否则 `409 acceptance_criteria_not_met`，`blockers` 逐网关列出
   `missing` / `mismatched`）。

通过后整批 `sealed=true` 并记录 `sealed_at`；重复确认返回 `200` 且
`already_sealed=true`（幂等）。封存后唯一被显式拒绝的写操作是**领新尝试号**（409）。

### 6. 重启后续验

所有批次、网关、尝试号、回执和封存标记都在 SQLite 文件里。
重启进程/容器后直接 `GET /batches/{id}` 即可恢复现场，未封存批次可继续补回执、确认封存。

---

## 端到端 curl 速览

```bash
B=http://localhost:8000
curl -s $B/batches -H 'Content-Type: application/json' \
  -d '{"batch_id":"b1","gateways":[{"gateway_id":"gw1","target_pem":"<目标叶证书 PEM>"}]}'
N=$(curl -s -X POST $B/batches/b1/gateways/gw1/attempts | python3 -c 'import sys,json;print(json.load(sys.stdin)["attempt_number"])')
curl -s $B/receipts/installed -H 'Content-Type: application/json' \
  -d "{\"gateway_id\":\"gw1\",\"attempt_number\":$N,\"fingerprint\":\"<落盘指纹>\"}"
curl -s $B/receipts/handshake -H 'Content-Type: application/json' \
  -d "{\"gateway_id\":\"gw1\",\"attempt_number\":$N,\"fingerprint\":\"<握手指纹>\"}"
curl -s $B/batches/b1 | python3 -m json.tool
curl -s -X POST $B/batches/b1/acceptance -H 'Content-Type: application/json' \
  -d "{\"attempts\":{\"gw1\":$N}}"
```

---

## 附：离线证书链覆盖检查 `POST /check`

维护窗口前提交 PEM 叶证书、中间证书和各机群可信根，按机群回答窗口内哪些时段有哪几条
证书链可用、哪里断档。只核对：签名、`BasicConstraints CA=TRUE`、有效期；每条链必须止于
机群指定根；覆盖用区间扫描，不逐秒试验。

```bash
python scripts/gen_sample.py /tmp/sample
curl -s http://localhost:8000/check -H 'Content-Type: application/json' \
  --data @/tmp/sample/request.json | python3 -m json.tool
```

请求/响应模型见 `app/models.py`，核心算法见 `app/service.py`，行为测试见
`tests/test_chaincheck.py`。

## 项目结构

```
app/main.py               FastAPI 入口：/check + 挂载验收路由、CORS、create_app()
app/models.py             /check 的请求/响应模型
app/service.py            证书解析、签名/CA 校验、建链、区间扫描
app/acceptance_store.py   SQLite schema、事务、尝试号/回执/封存领域逻辑
app/acceptance_api.py     验收 HTTP 路由与字段/路径兼容层
tests/test_chaincheck.py  原有链检查测试（13）
tests/test_acceptance.py  换证验收测试（24，含重启持久化与并发领号）
scripts/acceptance_demo.py 真实 HTTP 端到端自检
scripts/gen_sample.py     链检查演示 PKI 生成
```

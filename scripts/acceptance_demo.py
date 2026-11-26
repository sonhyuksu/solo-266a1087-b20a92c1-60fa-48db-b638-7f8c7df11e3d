#!/usr/bin/env python3
"""换证验收 API 端到端自检（标准库 + cryptography 生成演示证书）。

用法（服务已启动，例如 docker compose up --build 之后）：

    python scripts/acceptance_demo.py
    BASE_URL=http://127.0.0.1:8000 python scripts/acceptance_demo.py

脚本会登记一个带两台网关的批次，完整走一遍：
领号 -> 乱序回执 -> 原样重传 -> 改值冲突 -> 查询 -> 旧尝试号封存冲突
-> 按最新尝试封存 -> 封存后拒绝领号 -> 重启后数据仍在（需自行重启进程验证）。
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:8000")
BATCH = os.environ.get("BATCH_ID", "demo-batch")

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def call(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def make_leaf(cn: str) -> tuple[str, str]:
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2028, 1, 1, tzinfo=timezone.utc))
        .sign(key, None)
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return pem, cert.fingerprint(hashes.SHA256()).hex()


def main() -> int:
    print(f"== 换证验收自检 @ {BASE} (batch={BATCH}) ==")
    for _ in range(60):
        try:
            code, _ = call("GET", "/healthz")
            if code == 200:
                break
        except Exception:
            pass
        import time
        time.sleep(0.5)
    else:
        print("服务未就绪（/healthz）")
        return 2

    pem1, fp1 = make_leaf("demo-gw-1")
    pem2, fp2 = make_leaf("demo-gw-2")

    code, body = call("POST", "/batches", {
        "batch_id": BATCH,
        "gateways": [
            {"gateway_id": "gw-1", "target_pem": pem1},
            {"gateway_id": "gw-2", "target_pem": pem2},
        ],
    })
    if code == 409:
        # 重复跑演示：删掉旧批次重来。
        call("DELETE", f"/batches/{BATCH}")
        code, body = call("POST", "/batches", {
            "batch_id": BATCH,
            "gateways": [
                {"gateway_id": "gw-1", "target_pem": pem1},
                {"gateway_id": "gw-2", "target_pem": pem2},
            ],
        })
    check("登记批次 200", code == 200, f"{code} {body}")
    check("目标指纹由 PEM 正确推导",
          {g["gateway_id"]: g["target_fingerprint"] for g in body.get("gateways", [])}
          == {"gw-1": fp1, "gw-2": fp2})

    attempts: dict[str, int] = {}
    for gw in ("gw-1", "gw-2"):
        code, body = call("POST", f"/batches/{BATCH}/gateways/{gw}/attempts")
        check(f"{gw} 首次领号 = 1", code == 200 and body.get("attempt_number") == 1, f"{code} {body}")
        attempts[gw] = body["attempt_number"]

    # gw-1：先握手后落盘（乱序），再原样重传。
    code, body = call("POST", "/receipts/handshake",
                      {"gateway_id": "gw-1", "attempt": 1, "fingerprint": fp1})
    check("gw-1 握手回执（先到，乱序）", code == 200 and body["matches_target"] is True, str(body))
    code, body = call("POST", "/receipts/handshake",
                      {"gateway_id": "gw-1", "attempt_number": 1, "fingerprint": fp1})
    check("原样重传照收并标记 duplicate", code == 200 and body.get("duplicate") is True, str(body))
    code, _ = call("POST", "/receipts/installed",
                   {"gateway_id": "gw-1", "attempt_number": 1, "fingerprint": fp1})
    check("gw-1 落盘回执", code == 200)

    # 同号同类改值 -> 409（先制造一条已存在的 installed 错误值，再改正确也冲突）
    call("POST", "/receipts/installed",
         {"gateway_id": "gw-2", "attempt_number": 1, "fingerprint": "00" * 32})
    code, body = call("POST", "/receipts/installed",
                      {"gateway_id": "gw-2", "attempt_number": 1, "fingerprint": fp2})
    check("同号同类回执改值 -> 409", code == 409 and body.get("code") == "receipt_conflict",
          f"{code} {body}")

    # gw-2 用第 2 次尝试走正确流程。
    code, body = call("POST", f"/batches/{BATCH}/gateways/gw-2/attempts")
    check("gw-2 第二次领号 = 2", code == 200 and body.get("attempt_number") == 2, str(body))
    attempts["gw-2"] = 2
    call("POST", "/receipts/installed",
         {"gateway_id": "gw-2", "attempt_number": 2, "fingerprint": fp2})
    call("POST", "/receipts/handshake",
         {"gateway_id": "gw-2", "attempt_number": 2, "fingerprint": fp2})

    code, query = call("GET", f"/batches/{BATCH}")
    check("查询 200 且列出最新尝试号", code == 200 and query["latest_attempts"] == attempts,
          str(query.get("latest_attempts")))
    gw2 = next(g for g in query["gateways"] if g["gateway_id"] == "gw-2")
    check("gw-2 最新尝试达标（旧的错误回执忽略）", gw2["ready"] is True, str(gw2["status"]))

    # 用过期的 gw-1 尝试号（假设查询后又领了新号）测乐观锁。
    code, new_attempt = call("POST", f"/batches/{BATCH}/gateways/gw-1/attempts")
    stale_map = dict(attempts)  # gw-1 仍写 1，但服务端已是 2
    code, body = call("POST", f"/batches/{BATCH}/acceptance", {"attempts": stale_map})
    check("所见尝试已过期 -> 409 attempt_changed",
          code == 409 and body.get("code") == "attempt_changed", f"{code} {body}")

    # 新尝试缺回执 -> 不达标 409。
    attempts["gw-1"] = new_attempt["attempt_number"]
    code, body = call("POST", f"/batches/{BATCH}/acceptance", {"attempts": attempts})
    check("新尝试缺两份回执 -> 409", code == 409, f"{code} {body}")

    # 补齐 gw-1 新尝试的两份回执后封存。
    for kind in ("installed", "handshake"):
        code, _ = call("POST", f"/receipts/{kind}",
                       {"gateway_id": "gw-1", "attempt_number": attempts["gw-1"], "fingerprint": fp1})
        check(f"gw-1 新尝试 {kind} 回执", code == 200)

    code, body = call("POST", f"/batches/{BATCH}/acceptance", {"attempts": attempts})
    check("两份指纹均匹配且尝试号一致 -> 封存 200", code == 200 and body.get("sealed") is True,
          f"{code} {body}")

    code, body = call("POST", f"/batches/{BATCH}/gateways/gw-1/attempts")
    check("封存后拒绝再领号 -> 409 batch_sealed",
          code == 409 and body.get("code") == "batch_sealed", f"{code} {body}")

    print()
    if failures:
        print(f"共 {len(failures)} 项失败: {failures}")
        return 1
    print("全部检查通过。重启服务（SQLite 卷）后 GET /batches/%s 仍应显示 sealed=true。" % BATCH)
    return 0


if __name__ == "__main__":
    sys.exit(main())

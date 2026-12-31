# 01 · 架构

> 状态：CURRENT（2026-12-21 源码核查）。入口：[`../../README.md`](../../README.md)、
> 配置与测试：[`02-config-and-testing.md`](02-config-and-testing.md)、
> 限制：[`03-known-limitations.md`](03-known-limitations.md)。

## 1. 定位与边界

`zldns` 是纯 Zig 实现的 DNS 查询与加密 DNS 服务应用，不内嵌 Python；两种明文后端共用 `zlcore` 的 DNS 状态机：

| 后端 | 传输 | 说明 |
|---|---|---|
| `posix` | Linux 内核 UDP/TCP socket | 每个上游独立解析；UDP 截断后回退 TCP |
| `zlstack` | zlstackd UDS/SHM 用户态网络 | 上游由 daemon `[dns].servers` 配置，当前 IPv4、A/AAAA |
| `both` | 两路并发 | 单路失败时保留另一路结果并返回非零退出码 |

记录类型支持 `a` / `aaaa` / `both`，`both` 并行请求 A 与 AAAA。加密传输（DoH/DoT/DoQ）走本机内核 socket，往返封装与 TLS/QUIC 状态机由纯 Zig 与 `zlcore`/`zlquic` 提供，不依赖 OpenSSL 或 `std.crypto.tls.Client`。

## 2. 模块划分（`src/`）

| 模块 | 职责 |
|---|---|
| `main.zig` / `cli.zig` | 入口与命令行选项（`query` / `serve` / 证书生成子命令） |
| `query_cmd.zig` / `server_cmd.zig` | 查询与加密服务端命令编排 |
| `config.zig` | TOML 配置解析、默认值与校验 |
| `forward.zig` / `server.zig` | 明文递归转发与会话；`serve` 监听/转发/就绪与退出 |
| `encrypted.zig` / `http1.zig` | DoH/DoT 加密上游与 HTTP/1.1 POST 封装 |
| `tls_client.zig` / `tls_server.zig` | 纯 Zig TLS 1.3 客户端/服务端 |
| `quic_client.zig` / `quic_server.zig` / `quic_udp.zig` | DoQ 客户端/服务端（zlquic native QUIC 引擎） |
| `cache.zig` | 跨进程正缓存（按上游/传输/校验配置/名称/记录类型区分） |
| `cert_gen.zig` | 自签与实验性 ML-DSA-65 证书/链/OCSP/CRL 生成 |
| `net_util.zig` / `signals.zig` / `cancel.zig` / `spin.zig` | 地址工具、信号、取消与自旋辅助 |

## 3. 查询路径

### 3.1 明文查询（`zldns query`）

- `backend=posix`：按 `[posix].servers`（1–2 个 IPv4/IPv6 上游，可混用）逐次尝试；每次尝试受 `[posix].timeout_ms` 与 `attempts` 约束，所有请求共用顶层 `timeout_ms` 总预算。
- `backend=zlstack`：经 `[zlstack].ipc_path`（或 `ZLSTACK_IPC_PATH`，默认 `/var/run/zlstack.sock`）向 daemon 提交查询；用户态同步 UDS 操作受 zlcore 控制面等待限制。
- `backend=both`：两路并行，单路失败保留另一路地址；IPv4/IPv6 字面量按记录类型直接匹配。
- 顶层 `timeout_ms` 与命令行 `--backend`/`--type` 等覆盖文件配置；SIGINT/SIGTERM 触发取消，等待各 Resolver 返回控制权后释放查询句柄。

### 3.2 加密上游客户端（`https` / `tls` / `quic`）

- DoH：HTTPS POST `application/dns-message`，默认端口 443、路径 `/dns-query`。
- DoT：TLS 1.3 + DNS 长度前缀，默认端口 853。
- DoQ：`doq` ALPN、独立双向流，默认端口 853，基于 `zlquic` native 引擎。
- 密钥交换优先 **X25519MLKEM768**，对端不支持时回退 X25519；证书默认用系统 CA 校验，可用 `ca_file` 覆盖。
- 每次交换使用独立连接，响应上限 4096 字节。

### 3.3 加密 DNS 服务端（`zldns serve`）

- 同一进程可按 `[server]` 同时监听 DoH（HTTP/1.1，支持 GET/POST）、DoT 与 DoQ，支持 IPv4/IPv6 多地址；省略端口即关闭对应监听。
- 转发到 `[server].upstream_address:upstream_port`（默认 53，内核 socket），转发时随机化上游事务 ID 并校验响应问题段；UDP 收到截断标记后回退 TCP。
- 活跃连接/流受 `max_inflight` 共享容量与 `timeout_ms` 限制；DoQ 要求独立双向流上的 DNS 长度前缀报文且事务 ID 为 0。
- 监听就绪输出 `ZLDNS_SERVER_READY`；SIGINT/SIGTERM 停止监听并收尾。

## 4. 缓存

`[cache].directory` 非空时启用跨进程正缓存（目录需由运行账户拥有且为私有权限，如 `0700`）。缓存键包含上游、传输、校验配置、名称和记录类型；`capacity` 默认 256、上限 4096；TTL 取 CNAME 链和最终记录的最短值，并受 `max_ttl` 与 DoH HTTP 缓存指令约束。TTL=0、失败与负响应不缓存；诊断字段 `cache=hit` 表示复用。

## 5. TLS 与后量子边界

- 默认生产姿态：**X25519MLKEM768 + EC P-256 证书**；可用 `min_rsa_bits`（默认 2048）与 `allow_rsa`/`allow_ecdsa`/`allow_ed25519` 收紧签名策略。
- 实验性 ML-DSA-65（草案 `draft-ietf-tls-mldsa-06`，临时码点 `mldsa65(0x0905)`）仅与自家纯 Zig 客户端互通，客户端需 `allow_mldsa=true` 且显式 `ca_file`。
- 服务端可加载单证书或链（`cert.pem`/`chain.pem`/`fullchain.pem`）及可选 `ocsp_file`（BasicResponse DER staple）；客户端支持 `require_ocsp` 与 `crl_file`（仅 ML-DSA 路径）。
- 证书生成命令：`gen-pqc-cert`、`gen-pqc-chain`、`gen-pqc-hierarchy`（同时产出 `ocsp.der`、`crl.der`、`crl-revoked.der`）。

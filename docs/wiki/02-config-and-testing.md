# 02 · 配置与测试

> 状态：CURRENT（2026-12-21 源码核查）。配置字段以 [`../../src/config.zig`](../../src/config.zig)
> 与示例 [`../../zldns.example.toml`](../../zldns.example.toml) 为准。

## 1. 构建与依赖

- Zig 0.16.0；在同一父目录检出 `zldns`、`zlcore`、`zlquic`、`zlstack-abi`、`zlstack`。
- `build.zig.zon` 通过相对路径依赖 `../zlcore`，`toml` 依赖远程 `sam701/zig-toml`（`zig-0.16` 分支 commit `8685923`，锁定 tarball 哈希），不在仓内 vendoring。
- 常用命令：

```sh
cd zldns
zig build                       # 安装 zig-out/bin/zldns
zig build test                  # 单元测试 + 单仓风格门禁
zig build e2e                   # 回环加密客户端与服务端 e2e（需 openssl；DoQ 需 aioquic）
```

## 2. 配置字段

顶层：

| 字段 | 默认 | 说明 |
|---|---|---|
| `backend` | `"zlstack"` | `"posix"` / `"zlstack"` / `"both"` / 加密上游 `"https"` / `"tls"` / `"quic"` |
| `record_type` | `"a"` | `"a"` / `"aaaa"` / `"both"` |
| `timeout_ms` | `5000` | 总预算（`1..60000`） |
| `diagnostics` | `false` | 输出成功状态与 UDP 发送次数等诊断 |

`[posix]`：

| 字段 | 默认 | 说明 |
|---|---|---|
| `servers` | `[]` | 1–2 个 IPv4/IPv6 上游；IPv6 带端口写 `[2001:db8::53]:53`；链路本地地址拒绝 |
| `timeout_ms` | `1000` | 每次尝试预算（`100..5000`） |
| `attempts` | `2` | 每个上游尝试次数（`1..dns.max_attempts_per_upstream`） |

`[zlstack]`：

| 字段 | 默认 | 说明 |
|---|---|---|
| `ipc_path` | `null` | daemon UDS，优先于 `ZLSTACK_IPC_PATH`，均省略时 `/var/run/zlstack.sock` |

`[encrypted]`：

| 字段 | 默认 | 说明 |
|---|---|---|
| `address` | `""` | IPv4/IPv6 字面量 |
| `server_name` | `""` | 证书 DNS 名称（≤253 字符） |
| `port` | 按后端：DoH 443，其余 853 | 显式覆盖端口 |
| `path` | `"/dns-query"` | 仅 DoH 路径 |
| `ca_file` | `null` | 自定义信任 CA；省略用系统 CA |
| `min_rsa_bits` | `2048` | `2048..16384` |
| `allow_rsa` / `allow_ecdsa` / `allow_ed25519` | `true` | 证书签名算法策略（不可全部关闭） |
| `allow_mldsa` | `false` | 实验性 ML-DSA-65（纯 Zig 客户端互通） |
| `require_ocsp` | `false` | 强制 OCSP staple；要求 `allow_mldsa=true` 且 `ca_file` 非空 |
| `crl_file` | `null` | PEM/DER CRL 吊销列表；要求 `allow_mldsa=true` |

`[cache]`：

| 字段 | 默认 | 说明 |
|---|---|---|
| `directory` | `null` | 非空启用跨进程正缓存；目录需私有权限 |
| `capacity` | `256` | `1..4096` |
| `max_ttl` | `3600` | 秒 |

`[server]`（仅 `serve`）：

| 字段 | 默认 | 说明 |
|---|---|---|
| `addresses` | `["127.0.0.1"]` | IPv4/IPv6 监听地址（1–16 个） |
| `https_port` / `https_path` | `null` / `"/dns-query"` | DoH HTTP/1.1；端口与 `tls_port` 不得相同 |
| `tls_port` | `null` | DoT |
| `quic_port` | `null` | DoQ（可与 DoT 同号，TCP/UDP 分离） |
| `cert_file` / `key_file` | `""` | PEM 证书/私钥（必填且非空） |
| `ocsp_file` | `null` | 可选 BasicResponse DER staple |
| `upstream_address` / `upstream_port` | `""` / `53` | 递归上游（必填，端口非 0） |
| `timeout_ms` | `5000` | `1..60000` |
| `max_inflight` | `128` | `1..4096`；DoQ 另有内部流/队列内存预算（见 §2.1） |

至少配置 `https_port`/`tls_port`/`quic_port` 之一，否则校验返回 `error.MissingListeners`。

### 2.1 DoQ 内存预算（源码常量，2026-12-21）

`src/quic_server.zig` 对 DoQ 服务端实施独立于 `max_inflight` 的硬预算，超限 fail-closed：

| 项 | 值 | 行为 |
|---|---|---|
| 单连接流缓冲上限 | `max_conn_buffered = 4 * 65535`（约 256 KiB） | `streamBudgetAllows` 限制单连接累计缓冲，超限拒绝/关闭流 |
| 单 DNS 消息上限 | `max_dns = 65535` | 超过 DNS TCP 长度上限的消息拒绝 |
| 待处理作业队列 | `max_pending_jobs = 1024`，`max_queued_job_bytes = 8 MiB` | `queueAllows` 满时关闭连接（`doq_protocol_error` / `"doq queue full"`） |
| 待发送完成队列 | `max_pending_completions = 1024`，`max_queued_completion_bytes = 8 MiB` | 超限不排队，按协议错误处理 |
| QUIC 流上限 | `max_streams_bidi = 256`、`max_streams_uni = 8` | 默认 QuicConfig 注入 |

回归测试：`quic_server.zig` 内 "DoQ stream and queue memory budgets are enforced"。

## 3. 命令行覆盖与退出码

`query` 支持 `--config`、`--backend`、`--type` 等选项覆盖配置文件；省略 `--config` 时默认 zlstack、A 记录、5000 ms。

| 退出码 | 结果 |
|---|---|
| 0 | 返回地址或显示帮助 |
| 2 | 命令参数无效 |
| 3 | NXDOMAIN、NODATA 或字面量地址族不匹配 |
| 4 | 超时 |
| 5 | 配置、传输、协议或关闭失败 |
| 130 | 取消 |

## 4. 测试矩阵

| 入口 | 覆盖 | 依赖 |
|---|---|---|
| `zig build test` | `src/` 内联单元测试（配置校验、缓存、编解码、转发等）+ 工作区风格门禁 | Zig 0.16.0 |
| `python3 tests/encrypted_e2e.py zig-out/bin/zldns` | 本地 CA 与真实回环 DoH/DoT、CNAME 跟随、TTL 缓存、DoH 缓存指令 | `openssl` |
| `python3 tests/server_e2e.py zig-out/bin/zldns` | IPv4/IPv6 回环 DoH/DoT/DoQ、TCP 回退、错误事务 ID、原生 DoQ 客户端、ML-DSA 单证书/链/中间 CA/OCSP/CRL、优雅退出 | `openssl`、`aioquic` |
| `tests/run_zlstack_e2e.sh <zldns> <zlstackd> <xdp.o> <evidence-dir>` | 独立 netns + 真实 zlstackd 双后端、并行 A/AAAA、IPv6 上游 UDP→TCP 回退、混合上游切换、NODATA、超时、取消 | Linux 特权（netns/veth、bpffs、XDP）、Python 3、iproute2、bpftool、tcpdump、ripgrep |
| `python3 scripts/run_zldns_matrix.py`（工作区根） | 汇总 encrypted/client 与 server 回环矩阵，校验 `ENCRYPTED_DNS_GATE=PASS`、`DNS_SERVER_GATE=PASS` 等 marker | `openssl`、`aioquic`；默认输出到 `contract/matrix-results` |
| `CONTRACT_WITH_ZLDNS=1 ./scripts/contract_gate.sh`（工作区根） | 跨仓契约门禁 | 工作区依赖 |

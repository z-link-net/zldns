# zldns

> 架构图：[docs/archify/zldns-architecture.html](docs/archify/zldns-architecture.html)

DNS 查询应用，纯 Zig 实现，不依赖内嵌 Python。两个后端共用 zlcore 的 DNS 状态机。POSIX 后端通过 Linux 内核的 UDP／TCP socket 收发，zlstack 后端通过 zlstackd 的 UDS／SHM 和用户态网络收发。加密客户端与服务端均为纯 Zig 实现：DoT/DoH 使用自研 TLS 1.3 over TCP 客户端，DoQ 使用 zlquic 原生 QUIC 引擎。

在同一父目录检出 `zldns`、`zlcore`、`zlquic`、`zlstack-abi` 和 `zlstack`。构建复用远程 `zig-toml`（`zig-0.16` 分支，commit `8685923`，`build.zig.zon` 锁定 tarball 哈希），不在仓内 vendoring。使用 Zig 0.16.0，在 `zldns/` 执行 `zig build`、`zig build test` 和 `zig build e2e`。`zig build test` 还会运行工作区风格门禁；`zig build e2e` 运行无需特权的加密客户端与服务端回环测试，需要 `openssl` 生成测试证书，DoQ 测试还需要 `aioquic`。安装产物位于 `zig-out/bin/zldns`。

复制 [zldns.example.toml](zldns.example.toml) 为 `zldns.toml`，填写内核态上游和 daemon UDS。可设置以下字段。

| 字段                                       | 作用                                                                                                                                        |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `backend`                                  | `"posix"` 使用内核态，`"zlstack"` 使用用户态，`"both"` 并发执行这两路查询。加密上游可选择 `"https"`、`"tls"` 或 `"quic"`（DoQ）             |
| `record_type`、`timeout_ms`、`diagnostics` | 记录类型为 `"a"`、`"aaaa"` 或 `"both"`。所有请求共用总预算。诊断可输出成功状态                                                              |
| `[posix].servers`                          | 启用 POSIX 时为域名配置 1–2 个 IPv4／IPv6 DNS 上游，可混用。IPv6 地址带端口时写成 `[2001:db8::53]:53`。IPv6 上游须使用无需接口 scope 的地址 |
| `[posix].timeout_ms`、`[posix].attempts`   | 内核态每次尝试的预算和每个上游的尝试次数                                                                                                    |
| `[zlstack].ipc_path`                       | 指定 daemon UDS，优先于 `ZLSTACK_IPC_PATH`，两者均省略时使用 `/var/run/zlstack.sock`                                                        |

用户态上游由 zlstackd 的 `[dns].servers` 配置，目前使用 IPv4 传输，可查询 A 和 AAAA。命令行可覆盖文件里的后端、记录类型和总预算，并可开启诊断。省略 `--config` 时，默认使用 zlstack、A 记录、5000 毫秒。

### 加密上游

`[encrypted].address` 填 IPv4 或 IPv6 字面量，`server_name` 填证书中的 DNS 名称。默认验证系统 CA，可用 `ca_file` 指定信任的 CA。DoH 通过 HTTPS POST 发送 `application/dns-message`，默认端口 443、路径 `/dns-query`。DoT 使用 DNS 长度前缀，默认端口 853。DoH 与 DoT 都可用 `port` 覆盖。DoQ 使用 `doq` ALPN 与独立双向流，默认端口 853，同样可用 `port` 覆盖。 [DoH RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html) · [DoT RFC 7858](https://www.rfc-editor.org/rfc/rfc7858.html) · [DoQ RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html)

加密传输走本机内核 socket，由 Zig 原生实现：DoT 使用纯 Zig TLS 1.3 客户端加长度前缀，DoH 使用同一客户端加 HTTP/1.1 POST，DoQ 使用 zlquic 原生 QUIC 引擎、纯 Zig 的 TLS 1.3 客户端与服务端握手。TLS-over-TCP 客户端位于 zlcore 的 `impl.tls_client`，复用 zlquic 的 ClientHello 与证书校验逻辑以及 zlcore 的 TLS 记录层；zldns 只负责配置映射与 DoT/DoH 报文封装，不依赖 `std.crypto.tls.Client` 或 OpenSSL。证书默认用系统 CA 校验，`ca_file` 可指定自定义 CA。查询报文由 zlcore 编解码，每次交换使用独立连接，响应上限为 4096 字节。

DoT/DoH/DoQ 客户端都优先提供 **X25519MLKEM768** 混合密钥交换，服务端据此选择混合组，否则回退 X25519。可用 `[encrypted].min_rsa_bits`（默认 2048）与 `allow_rsa`/`allow_ecdsa`/`allow_ed25519` 收紧 DoT/DoH/DoQ 的证书签名策略；要把目标提到 128 位，建议设为 3072 或使用 ECDSA P-256/Ed25519。服务端默认证书仍建议使用 EC P-256。

**实验性 ML-DSA（后量子签名）**：可用 `zldns gen-pqc-cert <dir> [common-name] [validity-days]` 生成单张自签 ML-DSA-65 证书，或 `zldns gen-pqc-chain` / `gen-pqc-hierarchy` 生成自签 CA 链 / 叶+中间 CA+根 CA 三级链（默认 `localhost`、365 天；同时生成 `ocsp.der`、`crl.der`、`crl-revoked.der`）。DoQ、DoT 与 DoH 服务端可加载单证书 `cert.pem` 或链文件 `chain.pem`/`fullchain.pem`；`[server].ocsp_file` 可加载 OCSP staple。客户端需设置 `[encrypted].allow_mldsa = true` 并显式 `ca_file` 指向叶证书或 CA 证书；`require_ocsp = true` 强制校验 staple，`crl_file` 启用吊销检查。OCSP 支持 issuer 直签与 delegated responder，并提供 OCSPRequest 构建/校验；网络传输由上层负责。签名方案使用 draft-ietf-tls-mldsa-06 的 `mldsa65(0x0905)`（IANA 临时注册，Recommended=N），只能与自家纯 Zig 客户端互通。当前支持单张自签、自签 CA 链、中间 CA 链、OCSP staple 与 CRL；仍不支持真实/公共 CA 根、CT 与在线 OCSP 传输。生产环境请保持混合 KEX + P-256 签名。

### 缓存

设置 `[cache].directory` 后启用跨进程正缓存。目录须由运行账户拥有，权限为私有，例如 `0700`。缓存按上游、传输、校验配置、名称和记录类型区分。有界槽位数量由 `capacity` 配置，默认 256。TTL 取 CNAME 链和最终记录的最短值，再受 `max_ttl` 上限和 DoH HTTP 缓存指令约束，`max_ttl` 以秒计。TTL 为 0、失败和负响应会重新查询。诊断字段 `cache=hit` 表示复用。

```sh
zig-out/bin/zldns query example.com --config zldns.toml
zig-out/bin/zldns query example.com --config zldns.toml --backend both --type both
zig-out/bin/zldns query example.com --config zldns.toml --backend posix --type AAAA
```

单后端每行输出一个地址。双后端模式添加 `posix` 或 `zlstack` 前缀，单路失败时保留另一路的地址并返回非零退出码。双记录模式并行请求 A 和 AAAA，同一后端返回一族地址且另一族为 NODATA 时视为成功。其他错误优先级依次为取消、失败、超时、无地址。标准错误按后端和记录类型报告终态，开启诊断时一并输出成功状态和 UDP 发送次数。IPv4 和 IPv6 字面量按记录类型直接匹配。SIGINT 或 SIGTERM 请求取消，应用在各 Resolver 返回控制权后释放查询句柄。用户态同步 UDS 操作仍受 zlcore 控制面等待限制。

| 退出码 | 结果                                  |
| ------ | ------------------------------------- |
| 0      | 返回地址或显示帮助                    |
| 2      | 命令参数无效                          |
| 3      | NXDOMAIN、NODATA 或字面量地址族不匹配 |
| 4      | 超时                                  |
| 5      | 配置、传输、协议或关闭失败            |
| 130    | 取消                                  |

`tests/run_zlstack_e2e.sh` 在独立网络和挂载命名空间内启动真实 zlstackd 和测试 DNS 上游。测试覆盖双后端、并行 A／AAAA、IPv6 上游的 UDP 到 TCP 回退、混合上游切换、NODATA、超时和取消。双记录用例要求每个参与上游收到两种查询后才应答。脚本参数依次为 zldns、AF_XDP 构建的 zlstackd、工作区的 `xdp_af_xdp.o` 和新证据目录，均使用绝对路径。运行需要 Linux、创建命名空间和 veth、挂载 BPF 文件系统及加载 XDP 程序的权限，以及 Python 3、iproute2、bpftool、tcpdump 和 ripgrep。

`python3 tests/encrypted_e2e.py zig-out/bin/zldns` 使用本地 CA 和真实回环连接测试 DoH、DoT、CNAME 跟随、TTL 缓存和 DoH 缓存指令。测试需要 `openssl`，不需要额外 Python 包。

## 加密 DNS 服务端

```sh
zig-out/bin/zldns serve --config zldns.toml
```

在 `[server]` 配置监听地址、PEM 证书链和私钥，以及一个 IPv4 或 IPv6 递归上游。省略某个协议的端口即可关闭该监听。同一进程可同时监听 DoH 与 DoT 及两种地址族。证书默认建议使用 EC P-256（TLS 1.3），也可加载实验性 ML-DSA-65 单证书、自签 CA 链或中间 CA 链；`ocsp_file` 可加载 OCSP staple。DoH 使用 HTTP/1.1。服务端支持 `dot`/`http/1.1` ALPN，DoT/DoH 客户端也兼容未选择 ALPN 的服务端。

| 配置项                               | 行为                                                                       |
| ------------------------------------ | -------------------------------------------------------------------------- |
| `addresses`                          | 监听的 IPv4／IPv6 字面量，默认 `["127.0.0.1"]`                             |
| `https_port`、`https_path`           | DoH HTTPS HTTP/1.1，支持 GET 和 POST，默认路径 `/dns-query`                |
| `tls_port`                           | DoT，允许在一个 TLS 连接上连续查询                                         |
| `quic_port`                          | DoQ，协商 `doq` ALPN，在独立双向流上处理查询；可与 DoT 的 TCP 端口同号     |
| `cert_file`、`key_file`、`ocsp_file` | PEM 证书/私钥；`ocsp_file` 为可选 OCSP BasicResponse DER，随叶证书 stapled |
| `upstream_address`、`upstream_port`  | 递归上游，端口默认 53，UDP 收到截断标记后用 TCP                            |
| `timeout_ms`、`max_inflight`         | 单次转发和读写的超时、活跃连接和流的共享容量                               |

服务端用内核 socket 转发到配置的递归上游，缓存由上游负责。命令行 `query` 的 `[cache]` 仍用于客户端地址查询。监听就绪时输出 `ZLDNS_SERVER_READY`，SIGINT 或 SIGTERM 停止监听并收尾。服务端由 Zig 原生 TLS 1.3、HTTP/1.1 与 zlquic QUIC 引擎实现，转发时随机化上游事务 ID 并校验响应问题段。DoQ 服务端要求客户端在独立双向流上发送 DNS 长度前缀报文并置事务 ID 为 0。服务端协议依据见 [DoH](https://www.rfc-editor.org/rfc/rfc8484.html) · [DoT](https://www.rfc-editor.org/rfc/rfc7858.html) · [DoQ](https://www.rfc-editor.org/rfc/rfc9250.html)。

`python3 tests/server_e2e.py zig-out/bin/zldns` 使用独立客户端和真实 IPv4／IPv6 回环连接验收 DoH、DoT、DoQ、TCP 回退、错误事务 ID、原生 DoQ 客户端查询、ML-DSA 单证书/链/中间 CA/OCSP/CRL 实验路径和优雅退出。测试需要 `openssl` 与 `aioquic`。

## 许可证

Apache License 2.0

# 03 · 已知限制

> 状态：CURRENT（2026-12-21 源码核查）。跨仓限制登记见
> [`../../../zldoc/wiki/16-known-limitations.md`](../../../zldoc/wiki/16-known-limitations.md)。

## 1. 后端与传输

- 加密传输（DoH/DoT/DoQ）与 `serve` 转发均走本机 Linux 内核 socket；`zlstack` 仅用于 `query` 的用户态上游，且上游由 zlstackd `[dns].servers` 配置，当前仅支持 IPv4 传输与 A/AAAA 记录类型。
- 用户态同步 UDS 操作受 zlcore 控制面等待限制；`backend=both` 下单路失败仍返回非零退出码（但保留另一路结果）。
- `serve` 的 DoH 仅支持 HTTP/1.1（GET/POST），不提供 HTTP/2 或 HTTP/3 DoH；DoQ 服务端要求独立双向流、DNS 长度前缀且事务 ID 为 0；DoQ 作业/完成队列与单连接流缓冲有硬内存预算（默认各 1024 项 / 8 MiB、单连接约 256 KiB，超限关闭连接/流，见 [02](02-config-and-testing.md) §2.1），超限即拒绝而非排队降级。
- 每次加密上游交换使用独立连接，响应上限 4096 字节；不提供跨查询连接复用或请求管线化。

## 2. 证书与后量子（ML-DSA）

- ML-DSA-65（`allow_mldsa`）为实验能力：签名方案使用草案 `draft-ietf-tls-mldsa-06` 临时码点 `mldsa65(0x0905)`，只能与自家纯 Zig 客户端/服务端互通；生产环境建议保持 X25519MLKEM768 混合 KEX + EC P-256 签名。
- 仍不支持真实/公共 CA 根、证书透明度（CT）日志与在线 OCSP HTTP 传输；OCSP 仅支持加载/生成 BasicResponse 并随证书 stapled，网络传输由上层负责。
- `require_ocsp` 与 `crl_file` 依赖 `allow_mldsa=true`（且 `require_ocsp` 要求显式 `ca_file`）；非 ML-DSA 路径不做在线吊销查询。
- 默认证书校验系统 CA；测试/自签场景须显式 `ca_file`。

## 3. 缓存

- 仅缓存正响应；TTL=0、失败与负响应不缓存。
- 缓存目录必须由运行账户拥有且私有（如 `0700`），否则可能拒绝启动/使用；缓存按上游、传输、校验配置、名称和记录类型区分，不做跨配置共享。

## 4. 测试环境依赖

- `zig build e2e` 与 `tests/encrypted_e2e.py` 需要 `openssl` 生成测试证书；`tests/server_e2e.py` 的 DoQ 用例额外需要 Python `aioquic`。
- `tests/run_zlstack_e2e.sh` 需要创建网络/挂载命名空间、加载 XDP 程序及挂载 BPF 文件系统的特权，且参数（zldns、AF_XDP zlstackd、`xdp_af_xdp.o`、证据目录）均须为绝对路径。
- `scripts/run_zldns_matrix.py` 以 marker 字符串判定矩阵通过，依赖 `openssl` 与 `aioquic` 已安装。

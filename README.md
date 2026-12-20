# snell-v6-psk

[English](README_EN.md) | 简体中文

**Snell v6 原生单文件二进制高分 PSK 挖掘与流量特征筛查工具**（纯 Go 实现，零运行时依赖，`CGO_ENABLED=0` 静态编译），适配 **Windows / macOS / Linux（amd64 & arm64）**。

算法与常量 100% 比特级对齐 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)（`Alpha` 分支 `transport/snell/v6_profile.go`）。

---

## 核心特性

- **极速零分配挖掘**：核心 5 层短路筛选路径 **`0 B/op, 0 allocs/op`**，单核 \~250 万+/s，4 核 2.0GHz 虚机实测近 **1,000 万 PSK/秒**（现代多核桌面可达 **3,000 万 ~ 6,000 万+/秒**），通常 **1\~3 秒** 即可命中一条 100% 落入全部 27 项严苛门禁的 48 位 PSK。
- **开箱即用原生二进制**：无 Python / 动态库依赖，下载单文件直接运行，支持 Linux / macOS (Intel & Apple Silicon) / Windows (x64 & ARM64)。
- **密码学安全随机源**：每个工作协程独立使用 `crypto/rand` 256-bit 真随机种子初始化 `ChaCha8` CSPRNG（每 100 万次自动重播种），采用无模偏差拒绝采样生成默认 **48 位 `[A-Za-z0-9]`**（约 **285.8 bits** 熵），天然免转义兼容 YAML / URL / Surge / mihomo。
- **完整审计与首包仿真**：内置 `inspect` / `rules` / `dump` 子命令，支持对已有 PSK 进行真实 24B CONNECT 首包线格式仿真（首包总长、可打印 ASCII 占比、Popcount、香农熵、最长连续 ASCII 串、跨连接静态字节暴露面与大流稳态封装开销）。

---

## 推荐参数组合（27 项硬性门禁）

| 维度 | 硬性门禁条件 | 设计依据 |
| :--- | :--- | :--- |
| **1. 字节分布模型** | `generator = 1`<br>`g1 >= 92`，`g1/(g1+g2+g3) >= 58%` | 生成「可打印 ASCII + UTF-8 续字节 + 高位字节」，零控制字符；规避 `gen=0/2/3` 的直方图缺口与周期指纹，稳定触发全加密检测可打印比例豁免（Ex3）并逼近连续 ASCII 豁免（Ex4） |
| **2. 填充-密文交织** | `mixMode = 2` (`mixPRFStride`)<br>`mixRounds ∈ [2, 3]`，`mixStride ∈ [2, 7]` | 动态相位细粒度字节步长交织，充分抹平包内「低熵填充 → 高熵密文」的滑动窗口局部熵跃变 |
| **3. 流式分片与吞吐** | `chunkPolicy = 2`<br>`chunkMax >= 12288` B，`chunkInitial >= 800` B<br>`firstRecordCap >= 352` B，`chunkStep >= 1500` B<br>`chunkJitter >= 40` B，`idleResetSec ∈ [25, 80]` s | 慢启动爬坡 + 连续随机抖动；大流分片逼近标准 TLS 16 KiB 记录，稳态封装开销压至 **< 1%**，爬坡快且不易误重置 |
| **4. 写目标包长对齐** | `writePolicy = 2`<br>`writeSeq[0] ∈ [450, 1150]` B，`writeFirst >= 4`<br>`writeJitter ∈ [16, 88]` B，`writeJitterPct <= 36%` | 源码中唯一启用 `±writeJitter` 连续抖动的策略，消除 8 个离散长度桶的直方图尖峰聚类；首包落入黄金单 MSS 区间 |
| **5. 填充与开销控制** | `padMin <= 104` B，`padMax <= 540` B<br>`padCount >= 3`，`padInterval >= 5`<br>`smallLimit ∈ [144, 512]` B | 保护建连初期及小交互请求，同时拒绝 `padMax=730` 极端放大，控制大流量稳态周期填充频率 ≤ 20% |
| **6. Salt 隐蔽与前缀** | `saltBlockLen ∈ [44, 104]` B，`mixRoundsHS >= 2`<br>`prefixMinRecord <= 40` B，`prefixMaxRecord <= 96` B | 充分稀释首包 16B 随机盐，同时收紧 `saltPrefix + prefix` 长度，压低跨连接静态字节暴露面 |
| **7. 真实首包仿真** | 24B CONNECT 首包仿真：<br>`first_pkt_len <= 1380` B，`printable_ratio >= 52%` | 保障 PPPoE / IPv6 环境下首包单 TCP MSS 不分段，且混合密文后整包可打印 ASCII 稳定 > 50% |

---

## 快速使用

从 [Releases](../../releases) 下载对应平台二进制文件（或自行 `make build` 编译）：

```bash
# 1. 快速生成 1 条 100% 达标的 48 位 PSK（通常仅需 1~3 秒）
./snell-v6-psk generate

# 2. 满速挖掘 30 秒，输出综合评分最高的 Top 5（Ctrl+C 可提前优雅退出并输出当前最优）
./snell-v6-psk generate -n 5 --seconds 30

# 3. 凑齐 10 条达标候选后择优输出 Top 3，指定 64 位长度并输出 JSON
./snell-v6-psk generate -n 3 --pool 10 -l 64 --json

# 4. 审计/筛查已有 PSK
./snell-v6-psk inspect "your-existing-snell-v6-psk"

# 5. 从文件批量审计（每行一条，支持 # 注释）
./snell-v6-psk inspect -f psk_list.txt --json

# 6. 查看全部 27 项硬性门禁阈值 / 导出原始 Profile 字段
./snell-v6-psk rules
./snell-v6-psk dump "your-psk-here"
```

Windows PowerShell 示例：
```powershell
.\snell-v6-psk-windows-amd64.exe generate -n 5 --seconds 30
```

---

## 从源码构建

需要 Go 1.24+：

```bash
# 构建当前平台静态二进制
make build

# 一键交叉编译 Linux / macOS / Windows (amd64 & arm64) 全部 6 个二进制与 SHA256SUMS.txt
make build-all

# 运行单元测试（含 -race 竞争检测与 mihomo 黄金向量校验）和性能 Benchmark
make test
make bench
```

推送形如 `v1.0.0` 的 Git Tag 后，`.github/workflows/release.yml` 会自动交叉编译全部 6 平台二进制并发布 GitHub Release。

---

## 安全建议

- **一节点 / 一用户一独立 PSK**：Snell v6 的 Salt 块背景字节与每帧明文前缀仅由 `(psk, seq)` 确定性派生，强烈建议为不同节点或用户分别生成独立 PSK，避免大范围共享同一 PSK。
- **始终在本地重新生成**：切勿直接复用文档或公开示例中的 PSK。

---

## 致谢与许可

- 协议常量与派生算法对齐 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 与 [SagerNet/sing-snell](https://github.com/SagerNet/sing-snell)。
- 本项目基于 **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** 开源，详见 [LICENSE](LICENSE)。

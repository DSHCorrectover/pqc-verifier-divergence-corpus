# PQC Verifier-Divergence Corpus（v0.1-probe）

[![Multi-Target Matrix](https://github.com/DSHCorrectover/pqc-verifier-divergence-corpus/actions/workflows/multi-target-matrix.yml/badge.svg)](https://github.com/DSHCorrectover/pqc-verifier-divergence-corpus/actions/workflows/multi-target-matrix.yml)

**全球第一份 PQC 签名「跨实现 fail-closed 一致性」基准探针 + 活数据监控线。**
Correctover verifier-divergence-corpus 的 PQC 分线（v2.0-PQC 路线图第一步）。

## 背景锚
- 2026-12-02 八巨头（Amazon/Anthropic/Apple/Cloudflare/Google/Microsoft/OpenAI/Oracle）联合声明支持美国政府 NIST PQC 迁移指导意见
- 2026-09 两篇 ML-DSA 实现层攻击论文（南京理工×Télécom Paris「When Module Lattice Leaks」：4 条功耗迹恢复 ML-DSA-87 私钥；吕贝克/MPI-SP/Fraunhofer）：**算法未破，实现层流血**——与 Ed25519 小阶签名接受分歧（our corpus v1.1, DOI 10.5281/zenodo.24618874）同一剧本
- 我们的方法论平移：固定向量 + 幂等复现 + 跨实现对拍 + 变异自证

## v0.1-probe 基线（OpenSSL 3.5.7 × @noble/post-quantum 0.x）
| 算法 | 互操作(noble→openssl) | 互操作(openssl→noble) | 篡改畸变全拒 |
|---|---|---|---|
| ML-DSA-44 | PASS | PASS | 13/13 一致 |
| ML-DSA-65 | PASS | PASS | 3/3 一致 |
| ML-DSA-87 | PASS | PASS | 3/3 一致 |
| SLH-DSA-SHA2-128s | PASS | PASS | 3/3 一致 |

**诚实结论（全防如实报全防）**：本轮 32 例无分歧——两实现 fail-closed 行为完全一致。
此基线的价值 = 首个跨实现一致性可重放基准：后续任何新实现（liboqs/Go/rust/HSM）接入时，
本矩阵即是判定面；任何未来版本偏离本基线的 fail-open 行为将立即被活数据监控捕获。

## 证伪底线（变异自证）
`mutation-selftest.mjs` 向 harness 植入一个宽容 verifier（截断签名容忍漏洞）——
矩阵必须抓到它（MUTATION CAUGHT）才准出膛。**harness 抓不到变异 = 测试是装饰品，禁发布。**

## ctx 边界（noble 内部，openssl CLI 无 ctx 接口标 n/a）
- 0/255B context: accept；**256B: throw**（严格 FIPS 204 上限）——API 层异常行为分歧监控点

## 活数据机制（v0.2+ 路线）
1. 监控飞轮每周幂等重放 `run-all.sh`——基线漂移即告警
2. 实现扩容队列：liboqs(PQClean) / Go x/crypto / rustCrypto / HSM(FIPS 140-3 模块)
3. 向量扩容队列：ctx 深度对拍 / prehash (HashML-DSA) / externalMu / 参数集全矩阵 / seed-vs-expanded sk 编码分歧（openssl PKCS#8 双字段结构已实测发现）
4. 每次扩容：变异自证必须重跑且 PASS，否则该批向量不入库

## 正式向量类别（v0.3）
| 类别 | 例数 | 判定 |
|---|---|---|
| adversarial baseline (ML-DSA-44) | 16 | 双实现全一致 |
| extended (65/87/SLH/ctx) | 16 | 双实现全一致 + noble 严格 FIPS 204 ctx 上限 |
| mutation fuzz (确定性种子链) | 3000 | 0 分歧（EVP 层对碰） |
| ASN.1 结构畸变 (SPKI/lenfield/unused-bits/truncate) | 450 | openssl 解析层 fail-closed 全防, 0 CRASH |
| **empty-message-edge-case** | 专类 | **算法层安全（FIPS 204 允许空消息, noble accept, OpenSSL EVP accept）；但 openssl pkeyutl CLI 层 fatal：0 字节消息直接 "Could not allocate 0 bytes"，签名与验证均不可用——agent 系统经 shell 拼接 openssl CLI 签收据/授权时，空 payload 会产生静默失败。manifest 标注：算法层安全，运维层（CLI）存在 fatal 限制** |

## 证伪底线与确定性
- 每批向量变异自证必须 PASS（植入宽容 verifier 必须被抓），否则不入库
- 签名确定化（fixed extraEntropy）→ `snapshot-vectors.mjs` 幂等重放逐字节一致（VECTORS.sha256 f2823254…）
- C 探针 exit-code 严格映射（0=accept, 1=reject/error）——探针自身曾被 exit-code bug 污染判读，已修并入规矩：跨语言探针必须做「全拒绝 Mock 验证器」自检
- 完整 POC 复现链：确定性种子（base key=sha256('base'+i), case rng=mulberry32(c*7919+13)）+ 字节快照 + 双哈希锁

## 复现
```bash
npm i @noble/post-quantum @noble/hashes   # openssl>=3.5 需在 PATH
./run-all.sh
```
预期：32 例 0 分歧 + MUTATION-SELFTEST PASS。

## 纪律
- 三锚引用：repo commit + Zenodo DOI（v0.2 注册）+ 向量锁 manifest.sha256
- 禁 over-claim：v0.1-probe 是**一致性基线**不是「发现漏洞」；发现类声明只在动态复现升级后出膛（assertion-grade: A-structural ≤ A-dynamic ≤ A-poc）
- 零 CVE 数字 / 零价格 / individual submission（若入 I-D）

---
Guigui Wang | Correctover — AI Reliability

## IETF normative citation

This corpus is cited as the post-quantum instantiation of the cross-implementation divergence methodology in:

> **draft-correctover-ccs-11** — *Correctover Conformance Shape (CCS)* (individual submission; posted 2026-12-04), Section "Cross-Implementation Divergence Baselines": https://datatracker.ietf.org/doc/draft-correctover-ccs/

Government data-asset registration anchor: Shanghai IP Administration, acceptance no. 202612030000009 (under examination).

## v0.2 扩展（2026-12-05）：畸形私钥行为探针（noble s1/s2 fail-closed 实测 + t0 定性勘误）

**发现**：@noble/post-quantum 0.7.1 ml_dsa44 对 2560B 私钥的 10 个探针位（每 256B 置 0xFF）：
- **3/10 REJECT**：s1/s2 段（byte@256/512/768）触发 ETA 范围校验（`malformed key s1/s3 outside of ETA range [-2,2]`，ml-dsa.js:255 ETACoder）——fail-closed ✓
- **7/10 ACCEPT**：ρ/tr/t0 段（byte@0/1024..2304）无范围校验——**全链锚点：sk[2048]=0xFF（t0 段）→ sign 照常产出 → 签名对原始公钥 verify=true**（越界 t0 系数的畸形私钥产出完全有效、可分发的签名）
- **勘误（2026-12-05 当轮，诚实铁律）**：初稿将 t0 行为定性为「跨实现分歧点」——**言过其实，撤回**。13bit 编码的 t0 全值域合法（0..8191 → [-4096,4095] 无非法编码），「不校验」不是缺陷而是无校验必要；ρ/K/tr 同为无约束字段。**7/10 ACCEPT 中仅 byte@0(ρ)/1024..2304(t0) 属天然合法**——noble 对可校验字段（s1/s2）的 fail-closed 行为实际完整。
- 保留价值：①s1/s2 段 noble ETA 校验实测（3/10 REJECT，与 Quarkslab 的 OpenSSL 检查/liboqs 不检查构成三方对照，liboqs 侧待编译复现）②「无约束字段畸形字节仍产出完全有效签名」的全链可用性观察（sk[2048]→verify=true）——是观察不是分歧声明
- **路径级验证教训**：行为实测全真，但「分歧」结论在未实测 OpenSSL/liboqs t0 行为前即写入=结论超前于证据（callgraph-gate 同型失误）。当轮撤回，OpenSSL 手术后按实测重写。

## v0.3（2026-12-05）：OpenSSL 侧实测入阵——真分歧钉死（机制归因准确版）

**OpenSSL 3.5.7 PKCS8 手术实测**（seed+expanded 双载结构，手术重打包 DER 后导入）：

| 变体 | 字节位（2560B 展开布局） | OpenSSL 3.5.7 | @noble/post-quantum 0.7.1 |
|---|---|---|---|
| pristine 重打包 | — | 导入+签名 OK（手术自证） | keygen 管道绿 |
| s1 畸形 @300=0xFF | s1 段 | **REJECT**（`explicit ML-DSA-44 private key does not match seed`，ml_dsa_key.c:488） | **REJECT**（ETA range throw） |
| t0 畸形 @1500=0xFF | t0 段 | **REJECT**（同 seed-consistency 机制——t0 参与重导出比对） | **ACCEPT**（t0 13bit 全值域合法，且无 seed 可对照） |

**分歧锚（机制归因准确）**：同族 t0 越界畸形私钥——OpenSSL 拒（fail-closed via seed-rederivation consistency check）vs noble 收（单载展开、无从对照）→ **同输入跨实现不同判决，真实分歧**。畸形私钥产出完全有效签名（verify vs original pk=true）→ 分歧的实际后果=「OpenSSL 视角无效的 key 在 noble 视角正常工作并可分发签名」。
- 对照：liboqs（Quarkslab 披露 s1/s2 不检查；编译复现中，t0 行为待本仓实测回填）
- 诚实边界：OpenSSL 的拒因是 seed 一致性而非 t0 系数合法性；FIPS 204 对 PKCS8 是否携带 seed 属编码选择——分歧真实、归因如实
- 复现：`receipts-openssl-t0-20261205/`（三变体 pem + 手术脚本 + openssl 错误输出存证）；noble 侧 `receipts-noble-t0-replay.mjs`

## v0.3.1（2026-12-05）：liboqs 接入——三家分歧矩阵满格

**liboqs 0.18.0-dev（源码编译，OQS_ENABLE_SIG_ML_DSA=ON，本机实测）**：

| 变体（2560B 展开布局） | OpenSSL 3.5.7 | @noble/post-quantum 0.7.1 | liboqs 0.18.0-dev |
|---|---|---|---|
| pristine | 导入+签名 OK | OK | OK（sign+verify=1） |
| s1 畸形 @300=0xFF | REJECT（seed-consistency，ml_dsa_key.c:488） | REJECT（ETA range 校验） | **ACCEPT**（无任何检查；产出签名对原 pk verify=0=废签名） |
| t0 畸形 @1500=0xFF | REJECT（seed-consistency） | **ACCEPT 且签名对原 pk verify=true（完全有效、可分发）** | ACCEPT（但 verify=0 无效签名） |

**矩阵读法**（机制归因准确）：
- **s1 锚**：2v1 分歧（OpenSSL/noble 拒 vs liboqs 收）——复现 Quarkslab 披露 ✓（本仓独立编译+实测）
- **t0 锚**：2v1 分歧 + **noble 独有危害面**：noble 接受畸形 t0 且产出**对原公钥完全有效的签名**（可分发）；liboqs 同样接受但产出废签名（verify=0）——同「接受」不同后果，行为差异再深一层
- 诚实边界：liboqs t0 签名无效的机制（sign 内部重导出路径）未深挖，如实标注「观测行为，归因未验」；noble t0 有效签名与 t0 不参与验证方程一致（数学可解释）
- 探针源码：`receipts-liboqs-t0-20261205/mldsa_probe.c`（gcc -I build/include -L build/lib -loqs；输出逐行在案于本节）
- 收据：`RECEIPTS/noble-mldsa-t0-malformed-key-20261205.json`；幂等重放：`node receipts-noble-t0-replay.mjs`（重放守卫断言 accept-count=7 与 t0 全链锚，漂移即 fail）

## v1.2 扩展（2026-12-04）：第三实现（Python cryptography 51.0.0）接入
| 案例 | noble | OpenSSL 3.5.7 | cryptography 51 | 判定 |
|---|---|---|---|---|
| ML-DSA-44/65/87 互操作（noble 签 → 三家验） | accept | accept | accept | **三实现一致 fail-closed** |
| ML-DSA 三算法 × 篡改（flip0/trunc/flipEnd） | reject | reject | reject | **9/9 一致全拒** |
| SLH-DSA-SHA2-128s 互操作 | accept | accept | **throw（UnsupportedAlgorithm, OID 2.16.840.1.101.3.4.3.20）** | **支持矩阵缺口：cryptography 51 不解析 SLH-DSA SPKI** |
| SLH-DSA 篡改 ×3 | reject | reject | throw（同上） | 同上 |

**诚实结论**：ML-DSA 三实现 12/12 一致（0 分歧，全防如实报全防）；SLH-DSA 在 cryptography 51 为解析层不支持（部署可用性分歧记录在册——同一算法三家库可获性不同，这本身是迁移风险评估的输入）。
**自证链**：本轮修掉两个我方 harness 缺陷（noble Uint8Array→toString('base64') 无效、v1.1 前置密钥未生成）后矩阵才为真——再现「先查自己再断言他人」纪律；mutation-selftest PASS（MUTATION CAUGHT）。

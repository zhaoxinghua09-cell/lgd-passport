# Changelog

## 2.2.2 (unreleased) — 2026-12-13

- vectors: a `parent_scope` rewritten after signing is refused as `SIGNATURE_INVALID` (both sides, 17/17), which is what makes the declared ceiling binding rather than advisory.
- issuer chain: a repeated signer is refused (`ISSUER_CHAIN_LOOP`); three-level chains are exercised on both sides. Branch vectors 16/16 each; `zc` still 106/106 MATCH.

## 2.2.1 — 2026-12-13

Metadata-only release: 2.2.0 shipped code that states six propositions, but its README still said
`selftest 30/30` and nothing about the new branches. The description on PyPI is a published claim;
a stale one is the failure this project keeps naming. No code changed.

## 2.2.0 — 2026-12-13

六命题从"文字"变成"两侧可执行"，并补上 2.1.0 之后落地的四项。

- **P1 离线 DID**：`subject_did` 语法 + `verify_passport(did_documents=...)` 解析与钥匙绑定；三个独立错误码（`DID_UNRESOLVED` / `DID_DOCUMENT_MISMATCH` / `DID_KEY_NOT_BOUND`）。**不做网络解析**。
- **P2 `cnf`**：`issue_passport(cnf=True)` 携带 RFC 7800 `cnf.jkt`；拒 `CNF_MISMATCH` / `CNF_MALFORMED`。不替代请求签名。
- **P3 签发者链**：`issue_issuer_link` + `verify_passport(issuer_chain=...)`；根须在 `trust_roots`，拒断链/未钉根/末端与签名者不符。两级，可组合。
- **P4 逐跳 subset**：`issue_delegation(parent_scope=...)`；`verify_chain` 双向检查（声明不得超上级、本跳不得超自己声明的天花板）。
- Node 侧逐项镜像（cnf / DID / issuer chain / parent_scope）。
- 新增 `zc/branches/run_branches.py` 与 `run_branches_js.mjs`：各 14 条精确错误码用例，覆盖 DID / cnf / parent_scope / issuer chain（`BRANCHES 14/14`、`NODE-BRANCHES 14/14`）。
- 边界：**zc 106 条不覆盖上述新分支**（回归口径）；外部复跑仍为 0；P3 仅两级。

## 2.1.0 — 2026-12-13

三件：护照加 `subject_did` 语法校验；撤销三态 `status_tristate()`；`verify_request` 与 Node 侧对 UNKNOWN 一律 fail-closed。

- **`subject_did`（P1 的语法半）**：`issue_passport(..., subject_did=...)`，必须 `did:<method>:<id>`、无 fragment、无空白；签发与验证两端都拒；不带该字段的旧护照照常通过。**只判语法，不做解析**——true 只表示“可被解析”。
- **撤销三态**：`status_tristate(token, trust_roots, index, now, max_age=3600)` → `VALID / REVOKED / UNKNOWN`。过期、签发方不可信、缺 `iat`、下标越界一律 UNKNOWN。TSL draft-21 没有 `max_age` 字段，上限是验证方本地策略，并回显在结果的 `max_age` 里。
- **准入 fail-closed**：`verify_request(..., status=None)` 与 Node `verifyRequest(..., status=null)`——`None` 保持旧行为；`REVOKED` 与 `UNKNOWN` 分别以 `REVOKED` / `STATUS_UNKNOWN` 拒绝，日志可区分。
- **实测边界**：Python `selftest` 33/33、Node `negctl` 8/8、`node --check` 通过；`zc/run_all.py`（源码直跑，bundled node v24）**CASE-LEVEL 106/106 agree、VERDICT MATCH**——2.1.0 的两侧一致是这次真跑出来的。
- 兼容性：新字段可选，旧护照与旧校验器不受影响；真要做版本化，需先升记录 schema 并让旧读器显式失败。

## 2.0.3 — 2026-11-29

两件事：修掉一个陌生人第一分钟就会撞上的用法崩溃；把 `zc/v2_candidates` 的字节级实现（JCS / Merkle / action-ref）带进包里。

- **CLI 用法错误不再抛裸栈**（红队 RT-12）：`python -m lgd_passport verify` 不带 `path` 时，旧版在 `__init__.py:861` 抛 `TypeError: expected str, bytes or os.PathLike object, not NoneType`，读起来像库的 bug。现改为打印 `usage: python -m lgd_passport verify <path>` 并以 **rc 1** 退出；`jcs` / `export` 同理。业务判定逻辑一行未动。
- **candidates 层进入 wheel**：`zc/v2_candidates/` 新增 `jcs_check` / `merkle_root` / `action_ref_dual` 的 Python 与 Node 实现（字节级三分：规范化字节、树根、动作引用双形态）及三份向量（`jcs_vectors.json` / `merkle_vectors.json` / `actionref_vectors.json`），`parity_check.py` 同步扩展。
- **实测**（本机，干净环境）：`selftest` → `RESULT: 30/30 全部符合预期` rc 0；`verify` / `jcs` 无参 → 用法 + rc 1、无栈；2.0.2 的逐例比对口径（`CASE-LEVEL 106/106 agree`）不变。
- **发布快照边界**：PyPI 上的 2.0.3 wheel/sdist 构建于 `main@4aafe1c`；构建之后 `main` 上另有候选实现提交（`dup-member` / `nonce-replay` / `recompute-41`），**未进入 2.0.3**，留待 2.0.4。仓库领先于已发布版本，此处如实记录，不以后者冒充前者。

## 2.0.2 — 2026-11-27

判定口径收紧：不再只看"两侧都是 106 条"，改为**逐例比对**。同时把每次跑的结果存成机器可读回执——这是两家外部模型在红队复审里指出的最弱一环（"条数一致 ≠ 内容一致"、"结果不可被第三方逐条核对"），这一版正面回应。

- `VERDICT MATCH` 现在要求三条同时成立：条数相等且为 106、两侧逐例 `id` 序列完全相同、每条用例的 `ok` 逐条相同。任一不成立即为 `MISMATCH`。新增一行输出 `CASE-LEVEL xxx/106 agree`。
- 新增 `--json <path>`：写出回执，含两侧逐例结果（id / family / ok）、分歧清单（`diverge`）、11 份用例文件各自的 sha256 与清单根哈希（`manifest_root`）、以及 Python/Node 版本。第三方拿到回执即可确认"跑的是同一批用例、结论逐条相同"。
- 实测：`CASE-LEVEL 106/106 agree`、`PY 106/106 | JS 106/106`、`VERDICT MATCH`、exit 0；回执 `manifest_root=56990199c754b901…`。

## 2.0.1 — 2026-11-27

`zc/` 以模块名 `lgd_zc` 进入 wheel，`pip install lgd-passport` 从这一版起不再只拿到 1.2.2 那套校验器。至此 `2.0.x` 的版本号与能力才真正一致。

- 新增 `python -m lgd_zc` 与 `lgd-zc` 两个等价入口，一条命令跑 Python 侧与 Node 侧全量并判一致性；最后一行仍是 `VERDICT MATCH/MISMATCH/INCOMPLETE`。
- wheel 内含 106 条验收用例与 8 个 `.mjs` 交叉校验脚本（`conformance/`、`conformance_js/`、`spec/`、`v2_candidates/`），安装后无需仓库即可自跑。
- 干净虚拟环境实测：`python -m lgd_zc` → `PY 106/106 | JS 106/106`、`VERDICT MATCH`、exit 0；`lgd_passport selftest` 30/30；`didwba_check.py --selftest` PASS（20/20 解析、20/20 绑定、1/1 篡改、20/20 陷阱，derive 记 BY-DESIGN）。
- 目录未改名：仓库里仍叫 `zc/`，只在打包时映射为 `lgd_zc`，避免占用顶级模块名。

## 2.0.0 — 2026-11-27

版本号在 `pyproject.toml` 与 `js/package.json` 两处统一到 `2.0.0`，与仓库 tag `v2.0.0` 对齐；**PyPI 尚未发布 2.0.0**，`pip install lgd-passport` 目前仍装到 1.2.2。本条只理顺版本账，不代表已发版。

- `zc/` 第二版候选：十族验收用例 106 条 / 65 条判据，Python 与 Node 两套互不共享代码；`python zc/run_all.py` 出 `PY 106/106 | JS 106/106`、`VERDICT MATCH`。
- `zc/v2_candidates/` 新增 `didwba_map.py` / `didwba_check.py`：GB/Z 185.2 五段码 ↔ `did:wba` 离线绑定，20 例；`derive-code-from-did` 记 0/20（段 3/4 由注册方分配，推不出，属设计留空）。
- 文档化陷阱：五段码文本上是 8 个点分部分（首段 `1.2.156.3088` 自带 4 个点），按 5 段切会错位；该用例 20/20 检出。

## 1.2.2 — 2026-11-27

Now on PyPI (`pip install lgd-passport`). README install line corrected to the index name, with the release wheel kept as the no-index fallback. No verifier logic changed; the four readings below are the same run as 1.2.1.

- `selftest` 30/30, Node `negctl` 8/8, vector set 43/43 (error codes 21/21), parity 11/11 — all on the home machine, Python 3.13.18 / cryptography 50.0.2 / Node 22.23.2.

## 1.2.0 — 2026-11-27

First public release. Everything below was previously run only on the author's machine; the published numbers remain first-party dry runs.

- Python and Node implementations, no shared code, same semantics.
- `selftest` 30 checks; every negative must fail for the stated reason and carry a stable code.
- Vector set 43 checks: 8 JCS vectors, 1 golden bundle, 21 negatives, 6 identifier-resolution cases, 7 revocation cases, 4 status-list (TSL-shaped) cases.
- Cross-implementation parity 11 checks; error-code agreement 21 codes.
- Absorbed from published drafts: status-list/TSL interop (bit width 1/2/4/8, zlib, out-of-range rejection), identifier-equals-key-thumbprint binding (RFC 7638), passport TTL ceiling 86400 s, local ceiling on revocation-list staleness 3600 s.
- Not implemented, and stated as such: post-quantum candidate algorithms, selective disclosure (SD-JWT), a strong equality between identifier and responsible subject.

## Unreleased

- Nothing yet.

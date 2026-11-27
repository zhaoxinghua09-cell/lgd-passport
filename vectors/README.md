# 向量集 v1.2 · 用法

> **状态：本地成立，尚未发布。** 没挂到任何公开端点（如 `.well-known/`），因此不构成"对外向量"。

## 里面有什么

`vector-set-v1.json`（v1.2，2026-11-27）：

- **8 条 JCS 正向向量**：输入对象 + 期望规范化字节 + sha256。含 UTF-16 键序（`é/€/😀`）与数字边界（`1e30`、`-0.0`、`4.50`、`1e-27`）。
- **1 份 golden bundle**：护照 + 委派链 + 请求头 + 实体 + 钉住的信任根 + 固定时刻；期望 `actor` 与 `controller`。
- **21 条负向向量**：每条只破坏一处，并写明 `expected_error_code`。
- **C1 数据块**：`grammar` + `registry` + 6 条用例（语法错与未登记分开报）。
- **C6 数据块**：两份已签清单（新鲜 / 自报 max_age 过松）+ 7 条判读。
- **C6·TSL 数据块**：一份 Token Status List（`statuslist+jwt`，zlib 压缩位串）+ 4 条判读——这是与 `draft-le-00 §7` 互操作的那一格。

密钥由固定种子派生，护照 `jti` 固定（`pp_vector_root_0001`），因此**整份文件逐字节确定**。

## 怎么跑

```bash
python make_vectors.py      # 重新生成（确定性）
python check_vectors.py     # 43 项
python check_vectors.py --json
```

实测：**43/43，exit 0**。

| 组 | 项数 | 判什么 |
|---|---|---|
| JCS · Python / Node | 8 + 8 | 规范化字节与 sha256 逐字节对上 |
| golden bundle | 1 | 验过且主体一致 |
| 负向（11 条旧） | 11 | 逐错误码精确命中 |
| 负向（10 条新增） | 10 | C1 两档 + C6 四档 + TTL/指纹/TSL 四档 |
| C1 数据块 | 6 | 解析字段集自洽；语法错/未登记分开 |
| C6 数据块 | 7 | 清单新鲜度与"人被撤"分开 |
| C6·TSL 数据块 | 4 | 清单位、过期、位上有效、位上失效 |
| TS 吃同一份数据 | 1 | `node lepassport_ts.mjs checkdata` → 17/17 |
| 错误码对齐 | 1 | Python 与 Node 同码 → 21/21 |

## 错误码表

| 码 | 含义 |
|---|---|
| `CONTENT_DIGEST_MISMATCH` | 实体与 `content-digest` 不符 |
| `REQUEST_SIGNATURE_INVALID` | 请求签名不成立 |
| `SIGNATURE_INVALID` | 护照/委派签名不成立 |
| `FRESHNESS_OUT_OF_WINDOW` | 签名不在 created/expires 窗口内 |
| `FRESHNESS_WINDOW_EXCEEDED` | 窗口本身超过 300 秒 |
| `COVERAGE_MISSING` | 必覆盖字段没被签名覆盖 |
| `ACTOR_MISMATCH` | 签名者不是授权链末端 |
| `ALG_NOT_ALLOWED` | alg 不在白名单（含 `none` 降级） |
| `ISSUER_UNTRUSTED` | 签发方不在信任根 |
| `SCOPE_INSUFFICIENT` | 请求越权 |
| `IDENTIFIER_MALFORMED` | 标识不合语法（`namespace:local`） |
| `IDENTIFIER_UNRESOLVABLE` | 语法成立但没有登记 |
| `REGISTRY_ENTRY_INVALID` | 登记项与标识不自洽 |
| `REVOCATION_STALE` | 清单超过自报 `max_age` |
| `REVOCATION_MAX_AGE_TOO_LOOSE` | 清单自报上限超过本端可接受上限 |
| `REVOKED` | 主体/根 jti 在清单内，或 TSL 位非 0 |
| `PASSPORT_TTL_EXCEEDED` | 护照 `exp-iat` 超过 86400s（draft-le §4.2） |
| `KEY_THUMBPRINT_MISMATCH` | `key_thumbprint` 不等于 `agent_jwk` 的 RFC 7638 指纹 |
| `STATUS_LIST_BAD_BITS` / `STATUS_LIST_OUT_OF_RANGE` | TSL 位宽非 1/2/4/8；下标越界 |
| `SCOPE_ESCALATION` / `CHAIN_BROKEN` / `CHAIN_ROOT_MISMATCH` / `EXPIRED` / `MISSING_FIELD` / `KEYID_UNKNOWN` / `JWT_MALFORMED` / `TYP_MISMATCH` | 其余结构性错误 |

## 三处刻意的设计

1. **只破坏一处。** 负向向量除被测那处外处处良构（该重签的都重签了）。
2. **过期与陈旧分开表达。** 护照用 `exp`，吊销清单用 `issued_at + max_age`；清单走 `jwtSigOnly` 先验签再判陈旧，不让 `EXPIRED` 把 `REVOCATION_STALE` 埋掉。
3. **标识冒充必须"签得成立"。** 直接改 `key_thumbprint` 只会先撞签名（`SIGNATURE_INVALID`），测不到指纹这一层；所以该向量由签发方用真私钥签一份"指纹对不上"的护照。

## 还没做的

- 没有对外发布端点（要发布得走 S0–S8 与授权）；
- 未覆盖 C3（责任主体在凭证内的强等式）、C8（选择性披露）、C9（对外读数）；
- C1 用本地登记表，不是真解析端点；
- TSL 只做**解码与判位**，不做签发侧策略；
- 两实现均出自同一操作者之手，**不构成第三方实测**。

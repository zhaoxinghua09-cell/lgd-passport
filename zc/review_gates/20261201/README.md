# 发布前审查 · 十二门判器（2026-12-01 快照）

把「参加国际组织的基本要求」做成**可判不合格**的常驻门：九条原话各对应 G1–G12 中的门，
每门都有机器判据（缺一即红），门禁自己也有投毒样本。

## 怎么复跑（三条命令，都是只读）

```bash
# 1. 判器自测：每门投毒样本都必须判红
python standards_check_v5.py --selftest          # 期望：自测结论：58/58 通过

# 2. 原话 → 门映射
python standards_check_v5.py --map               # 期望：十条原话逐条有门

# 3. 跑一份台账（只读，--json 才落读数）
python standards_check_v5.py --ledger <台账.json> --json REQ12_READING.json
# 有 status=sent 且未过 12 门的件 → REFUSE，exit 3；全绿 → CLEAR，exit 0
```

## 文件

| 文件 | 是什么 |
|---|---|
| `standards_check_v5.py` | 十二门判器（本快照含 2026-12-01 的预扫健壮性修复与 3 条回归投毒样本） |
| `REQ12_READING_20261201.json` | 44 行台账的逐件逐门读数（sent 24 件，12 门全绿 0 件） |
| `看板_十二门_20261201.html` | 看板：0 外链、内联 SVG、每图 aria-label、断网可读 |
| `竞品对照_发布前审查门禁_20261201.md` | OpenID / W3C CCG / in-toto / Witness / APS 对照，链接当场实测 |
| `COMPETITOR_LINKS_20261201.json` | 上述链接的逐条 GET 结果（状态码 + 内容命中） |
| `PUBLIC_GREEN_LIST.json` / `PUBLIC_GREEN_LIST_20261201.md` | 公开通过清单：谁 12 门全绿（本轮 0 件）、谁差哪门、补什么；带判器与读数的 sha256 |
| `external_receipt_check.py` | 外人回执验真器（自测 13/13）：身份、commit、命令、步骤、时效、产物哈希，缺一 FAIL |
| `OUTSIDER_RUNBOOK_20261201.md` | 外人实跑 runbook：怎么跑、怎么写回执、怎么自验、口径边界 |
| `universe_align.py` | G10 对齐诊断器（自测 6/6）：逐件算 `universe` / S7 分母 / checked / 点名条数，只出建议不写台账 |
| `G10_ALIGN_20261201.json` | 上述诊断对 24 件 sent 的逐件读数与 propose 值（对齐 0 件、12 件只差两格） |
| `expert_sign_check.py` | G11 专家签字验真器（自测 11/11）：六步齐 + 产物 sha256 对得上，产物一改即 FAIL |
| `G10_G11_补法_20261201.md` | 双 0 两门照着改哪一格：G10 哪 12 件可机械补、G11 签字件范式与验收命令 |
| `发布前审查_九条要求本机实况_20261201.md` | 本机实况与本轮红队发现 |

## 口径

- 只判「这一件能不能出」，不判「你尽力了」。
- 门禁自己也被攻：改判器必须同时加回归投毒样本，否则视为未完成。
- 对外不写「唯一/首创/无人做到/断崖式领先/全部通过」。

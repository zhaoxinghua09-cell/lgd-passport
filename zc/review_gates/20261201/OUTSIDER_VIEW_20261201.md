# 外人视角实测回执（2026-12-01，第三批后）

> **口径先说死**：本节全部由 owner 本人在干净临时目录里匿名拉取、匿名复跑，属于**同操作者干跑**，
> **不记为「无关系第三方实测」**。S9/G5 那一格仍是 0，别把这份读成「外人已验过」。

## 一、拉取方式：匿名、不登录、不带 token

地址全部是公共 raw，任何人浏览器/GitHub 不登录都能直接打开：

`https://raw.githubusercontent.com/zhaoxinghua09-cell/lgd-passport/zc/review-gates-20261201/zc/review_gates/20261201/<文件名>`

目录落在 `%TEMP%\cleanroom3_d833e3cd`（空目录，无任何本地判器/依赖）。

## 二、逐件哈希对账（远端 == 本地，字节级）

| 文件 | 字节 | sha256 一致 |
|---|---|---|
| standards_check_v5.py | 51,843 | ✅ |
| expert_sign_check.py | 4,787 | ✅ |
| universe_align.py | 5,917 | ✅ |
| G10_ALIGN_20261201.json | 12,721 | ✅ |
| PUBLIC_GREEN_LIST.json | 21,609 | ✅ |
| 看板_十二门_20261201.html | 45,994 | ✅ |
| README.md | 2,757 | ✅ |

7/7 一致。`G10_ALIGN_20261201.json` 首轮 4 次超时，第 5 次取回后一致——**raw 域名在弱网下会间歇超时，不是 404**，这条也写下来，免得后来人误判成"文件没推上去"。

## 三、干净目录里复跑（不依赖本机任何东西）

```
自测结论：58/58 通过      (standards_check_v5.py --selftest)
自测结论：11/11 通过      (expert_sign_check.py --selftest)
自测结论：6/6  通过       (universe_align.py --selftest)
```

再用公开判器对台账重算一遍读数：

```
python standards_check_v5.py --ledger <44 行台账> --json REQ12_RERUN.json
→ REFUSE: 有已发件不满足12门   (exit 3)
→ REQ12_RERUN.json sha256[:16] = 4701C2EC8B90A218
```

与仓内 `REQ12_READING_20261201.json` 的 sha256[:16] **完全相同**。

**这条的意义**：别人拿到仓里的判器，对着同一份台账，能算出**字节一致**的结论——不是"我们说自己红的"，是可复算的红。

## 四、还差什么（不遮）

1. **真外人没跑过**。上面是本人在干净目录跑，属干跑。要变真，得有个不认识的人照 `OUTSIDER_RUNBOOK_20261201.md` 跑一遍，出自己的回执，再过 `external_receipt_check.py`。
2. **GitHub 匿名 API 仍 403**（rate limit），PR 页面直连也不通，所以"PR 在网页上长什么样"没法自证，只能自证 **raw 可取 + 内容对**。
3. **G10/G11 仍是 0/24**。本批只是把「怎么补」做到可执行（对齐器 + 签字验真器），没有也不许凭空把台账改成全绿。

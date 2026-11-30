# 外人实跑 Runbook（G5 / G9 用，2026-12-01）

目的：让**与 owner 无关的人**在干净机器上把我们的判器与套件跑一遍，产出可被机器验真的回执。
本人跑、本人签、本人提 PR——我们只做「提供可复跑件 + 验真器」，不替你写结论。

## 一、你需要的

- 一台干净机器（Windows / Linux 均可），Python 3.10+；
- 网络能访问 `https://github.com/zhaoxinghua09-cell/lgd-passport`；
- 一个 GitHub 账号（用来提 PR，证明回执出自你手）。

## 二、跑（四条命令）

```bash
git clone https://github.com/zhaoxinghua09-cell/lgd-passport.git
cd lgd-passport
git checkout <receipt 里要写的那个 40 位 commit，不许写 main>
python zc/review_gates/20261201/standards_check_v5.py --selftest   # 期望：58/58 通过
python zc/review_gates/20261201/standards_check_v5.py --map        # 期望：十条原话逐条有门
```

再跑被测件（若你接的是台账复算）：

```bash
python zc/review_gates/20261201/standards_check_v5.py --ledger <你要复算的台账.json>
```

把每一步的输出存成 `run.log`，记下 `sha256`。

## 三、写回执（`external_<item_id>.json`）

```json
{
  "item_id": "OUT-20261201-XX",
  "runner": "你的 GitHub 账号",
  "runner_collaborator": false,
  "ran_at": "2026-12-01T22:10:00",
  "host_os": "Ubuntu 24.04 / Windows 11",
  "python": "3.12.3",
  "commit": "bf55c22a84ed793c8275a2e26370501d429b4222",
  "clone_source": "public",
  "commands": ["python standards_check_v5.py --selftest", "python standards_check_v5.py --map"],
  "steps": 2,
  "steps_rc0": 2,
  "evidence_sha256": {"run.log": "<64 位 hex>"},
  "notes": "哪一步不顺、哪条期望与你的输出不符，写在这里"
}
```

## 四、自己先验一遍（验真器是开源的）

```bash
python zc/review_gates/20261201/external_receipt_check.py --receipt external_<item_id>.json
```

它只认这些硬条件，缺一即 FAIL：

| 条件 | 为什么 |
|---|---|
| `runner` 非空且**不在** owner 三账号内 | 自证不算外人 |
| `runner_collaborator` 显式 `false` | 含糊等于没说 |
| `commit` 是 40 位 sha（不许 `main`/`HEAD`） | 得钉住你跑的到底是哪一版 |
| `commands` 非空 | 没有命令就没有可复跑 |
| `steps > 0` 且 `steps_rc0 == steps` | 有步骤没跑通不算全量 |
| `ran_at` 在 30 天内且不在未来 | 旧回执与假时间都不算 |
| `evidence_sha256` 每个值 64 位 hex | 产物要对得上，不能只写「跑过了」 |

## 五、提交

把回执和 `run.log` 放进 PR，标题写 `outsider run: <item_id>`。
我们只做两件事：跑验真器、把回执登记进台账（**由 owner 单独点头后才动台账**）。

## 六、口径（写清楚，免得误会）

- 我们自己的脚本「模拟外人」跑出来的，只能记**同操作者干跑**，不能当外人实测；
- 你在自己机器上跑、自己签、自己提 PR，才算 `S9`；
- 你只对你真跑过的那几步背书，没跑的部分请在同一句里写明。

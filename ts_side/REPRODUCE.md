# One command, and what it is worth

This directory is a transparency-service implementation with its checks. Everything here is judged by
running it, not by reading it, and the point of `run_all.py` is that you do not have to trust the list
below — you can produce it.

```sh
python run_all.py
```

Requires Python 3.12+ with `cbor2` and `cryptography`. Go 1.23+ if you want the four cross-implementation
checks; without it they report `SKIPPED`, which is not a pass. Point `TSSIDE_READER` at
`scitt_cose_reader.py` to include the issuer check, which needs a reader to judge what it issued.

Exit code 0 means every check that ran passed. The report is written to
`_reproduce_work/report.json`, and it carries a sha256 for every `.py` file in this directory, so two
people running this can compare machines without comparing screenshots.

## English

**What it checks.** Fourteen checks in four kinds. (An earlier version of this line said fifteen; `run_all.py` runs fourteen plus the aggregate run, and the sixteenth — `corpus_check.py` — needs the corpus and is not in this zip. Corrected 2026-12-05.)

1. *Specification rules.* `c2sp_spec.py` (17 named refusals against tlog-checkpoint), `cosign_forms.py`
   (both cosignature forms, decided by payload length, counted separately), `policy.py` (policy
   inclusion, policy in force at a time, bootstrap as a refusal).
2. *Our own machinery, adversarially.* `ts_issuer.py` issues and a reader judges; `checkpoint.py` signs
   tree heads and 36 consistency pairs; `witness.py` refuses equivocation, gaps and stale claims;
   `multi_ts.py` counts quorum over distinct keys and refuses disagreement; `batch_issue.py` issues 2,048
   receipts over 65,536 leaves; `size_binding.py` measures whether a receipt's tree size is
   authenticated at all.
3. *Attestation, as a shut gate.* `attest.py` refuses an absent bundle, refuses a quote marked as
   simulated by name, and binds a quote to one statement and one nonce. There is no TEE on this
   machine, so production mode can only refuse — which is the honest state of that conformance item.
4. *Other people's code judging ours.* `interop_go/` (golang.org/x/mod/sumdb/note),
   `interop_ecosystem/` (transparency-dev/formats + merkle), `interop_witness/` (the
   transparency-dev/witness daemon, used as a library, unmodified), `interop_size/` (the same inflated-size
   cases put to transparency-dev/merkle).

**What the results are, as of 2026-12-05.** On a machine with Python 3.12 and Go 1.23: every check
passes, 0 failures, 0 skips. On a machine without Go: the Go four are skipped, the rest pass. The
counts are printed by `run_all.py` itself; do not take them from this paragraph, which will age.

**What it does not show.** These are checks I wrote against documents I read, and the third-party half
uses libraries, not people. No outside reader has run this yet — `READERS.md` says the same thing in one
line. A green run here means the things claimed in the receipts are reproducible; it does not mean anyone
independent agrees with the claims.

**One result worth reading twice.** `size_binding.py` reports that an RFC 9942 receipt's tree size is not
authenticated: an honest proof of depth k also verifies against size n+1, for every index when n is a
power of two. The strict verifier in this directory adds one condition after the loop (`fn == 0 and
sn == 0`) and refuses all of them while still accepting all honest receipts. transparency-dev/merkle
refuses 21 of 25 such cases because it checks proof length; the 4 it accepts are the ones where n and n+1
imply the same depth.

## 中文

**这是什么。** 一个带自检的透明日志签发端实现。这里的每一项都由运行来判定，不由阅读来判定；`run_all.py`
的意义在于：上面那张清单你不必信我，你可以自己跑出来。

```sh
python run_all.py
```

需要 Python 3.12+（`cbor2`、`cryptography`）。想要四项跨实现检查需 Go 1.23+；没有 Go 时它们报
`SKIPPED`，跳过不算通过。把 `TSSIDE_READER` 指向 `scitt_cose_reader.py` 可纳入签发端检查。

**检查了什么。** 四类：规范条文（c2sp 十七条拒绝、两种共签形态、策略透明）、自家机器的对抗性
自检（签发、检查点 36 对一致性、见证方三类拒绝、多签发端按 key 计票、2048 张收据/65536 叶、树大小是否
受认证）、以及别人的代码判我们的产物（Go 的 signed-note、transparency-dev 的 formats 与 merkle、其见证
守护进程、以及把同一批尺寸伪造交给 merkle 库）。

**结果。** 有 Go 的机器全过；无 Go 的机器跳过那四项 Go 检查，其余全过。具体数字由 `run_all.py` 自己打印，
不要引用本段——它会过时。

**不证明什么。** 这些是我按自己读到的文本写的检查，第三方那一半用的是库而不是人。至今没有任何外部读者
跑过它——`READERS.md` 里那行「No outside reader yet」说的就是这件事。这里全绿意味着回执里声称的东西
可复现，不意味着有人独立同意这些主张。

**一条值得读两遍的结论。** `size_binding.py`：RFC 9942 收据里的树大小并未受认证——深度 k 的诚实证明
对 size n+1 同样验过，n 为 2 的幂时每个索引都过。本目录的严格校验在循环后加一个条件（`fn == 0 且
sn == 0`）即可全部拒绝，同时诚实收据仍全部通过。

## The one claim the offline package cannot check, and how to check it

`run_all.py` needs no network on purpose, and that is why it cannot cover the loudest number in this
repository: 22/22 on `vectors-admission`. That number came from the corpus author's runner, so a
stranger holding the zip can verify everything except the figure we quote most.

```bash
pip install agent-evidence-vectors==0.39.0     # unpacks the corpus alongside the package
python corpus_check.py --verbose
```

`corpus_check.py` reads the published corpus files directly, runs **our** reader on each member as a
subprocess, and compares the admission answer with the manifest's `expected`. No harness, no
reference implementation. Current result: 22 members, `match 22`, `reason-parity 0`, `WRONG 0`.

Two controls are in the receipt, because a probe that cannot go red is decoration: flipping one
`expected.admitted` in a copy of the manifest produces `WRONG 1` and exit 1, and pointing `--corpus`
at nothing produces `CORPUS SKIPPED corpus-not-present` with exit 2 rather than a silent pass.

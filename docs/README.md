# did:wba demo endpoint

本目录托管一个可公开解析的 `did:wba` 文档，用于解析与互操作测试。

- DID：`did:wba:zhaoxinghua09-cell.github.io:lgd-passport:user:alice:e1_WIC5ZrPHeItnDA9580qCVoiOF6P7KWTj7JmpB3R1lCw`
- 解析地址：`https://zhaoxinghua09-cell.github.io/lgd-passport/user/alice/did.json`
- 绑定密钥：Ed25519 `Multikey`，指纹段即 RFC7638 JWK thumbprint
- 私钥不在此处，也不在本仓库；不在任何提交里
- 这是测试身份，不代表任何机构，不用于业务路由
- 校验器：`zc/v2_candidates/didwba_resolve.py --selftest`（Python 16/16）、`didwba_resolve.mjs --selftest`（Node 16/16）

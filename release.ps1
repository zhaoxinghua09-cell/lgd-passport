$ErrorActionPreference = "Stop"
$git = "C:\Users\SZYL\Doubao\chats\2026-10-14\new-chat\实测数据\MinGit\cmd\git.exe"
$gh  = "C:\Users\SZYL\Doubao\chats\2026-11-21\new-chat-26\tools\bin\gh.exe"
$token = (& "D:\标准\vault\get_github_pat.ps1" -Account zhaoxinghua09-cell).Trim()
$env:GH_TOKEN = $token
$repo = "C:\Users\SZYL\Doubao\chats\2026-11-23\new-chat-3\lepassport-public"
Set-Location $repo

& $git add -A
& $git -c core.safecrlf=false commit -q -m "fix: single-source paths for vectors/parity runners; README command names" 2>&1 | Out-String | Out-Null

$b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("x-access-token:$token"))
& $git config --local "http.https://github.com/.extraheader" "AUTHORIZATION: basic $b64"
& $git push origin main 2>&1 | Select-Object -Last 3
& $git tag -f v1.2.0
& $git push -f origin v1.2.0 2>&1 | Select-Object -Last 3
& $git config --local --unset "http.https://github.com/.extraheader"

$notes = @"
Offline verifier + negative-control vector set for agent passports, delegation chains and RFC 9421 signed requests.

Install without PyPI (the index name is reserved but not yet published):

``pip install https://github.com/zhaoxinghua09-cell/lepassport/releases/download/v1.2.0/lepassport-1.2.0-py3-none-any.whl``

Readings on the author's machine, all exit 0: Python selftest 30/30, Node negctl 8/8, vector set 43/43, cross-implementation parity 11/11. These are first-party dry runs, not third-party testing.

Come and break it: see docs/WANT_TO_BREAK_IT.md.
"@
$notesPath = Join-Path $env:TEMP "relnotes.md"
Set-Content -LiteralPath $notesPath -Value $notes -Encoding utf8NoBOM
& $gh release create v1.2.0 "$repo\dist\lepassport-1.2.0-py3-none-any.whl" --repo zhaoxinghua09-cell/lepassport --title "lepassport 1.2.0" --notes-file $notesPath 2>&1 | Select-Object -Last 3

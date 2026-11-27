$ErrorActionPreference = "Stop"
$git = "C:\Users\SZYL\Doubao\chats\2026-10-14\new-chat\实测数据\MinGit\cmd\git.exe"
$gh  = "C:\Users\SZYL\Doubao\chats\2026-11-21\new-chat-26\tools\bin\gh.exe"
$token = (& "D:\标准\vault\get_github_pat.ps1" -Account zhaoxinghua09-cell).Trim()
$env:GH_TOKEN = $token
$repo = "C:\Users\SZYL\Doubao\chats\2026-11-23\new-chat-3\lepassport-public"

Set-Location $repo
if (-not (Test-Path ".git")) {
  & $git init -q -b main
}
& $git config user.name "Xinghua Zhao"
& $git config user.email "zhaoxinghua09-cell@users.noreply.github.com"
& $git add -A
& $git -c core.safecrlf=false commit -q -m "lepassport 1.2.0: offline agent-passport verifier + 43-check vector set, Python/Node parity" 2>&1 | Out-String
& $git log --oneline -1

# create the public repo if it does not exist
$exists = (& $gh api "repos/zhaoxinghua09-cell/lepassport" 2>&1) -join ""
if ($exists -match "Not Found") {
  & $gh repo create "zhaoxinghua09-cell/lepassport" --public --description "Offline verifier + negative-control vector set for agent passports, delegation chains and signed requests (Python + Node, no shared code)" 2>&1
}

# push using a temporary extraheader, removed afterwards so the token is not left in .git/config
$b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("x-access-token:$token"))
& $git config --local "http.https://github.com/.extraheader" "AUTHORIZATION: basic $b64"
& $git remote remove origin 2>$null
& $git remote add origin "https://github.com/zhaoxinghua09-cell/lepassport.git"
& $git push -u origin main 2>&1 | Select-Object -Last 6
& $git config --local --unset "http.https://github.com/.extraheader"
"push done; token header removed: " + (-not ((& $git config --local --get "http.https://github.com/.extraheader" 2>$null) -join ""))

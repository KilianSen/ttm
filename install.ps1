# Install TTM on Windows:  irm https://github.com/KilianSen/ttm/releases/latest/download/install.ps1 | iex
# (to also trust a folder tree:  & ([scriptblock]::Create((irm <url>))) --trust C:\code )
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # the progress bar makes downloads in PS 5.1 very slow
# TLS 1.2 (and 1.3 where .NET knows it) only: PowerShell 5.1 may still allow SSL3/TLS 1.0
$proto = [Net.SecurityProtocolType]::Tls12
try { $proto = $proto -bor [Net.SecurityProtocolType]'Tls13' } catch { }
[Net.ServicePointManager]::SecurityProtocol = $proto
$repo = if ($env:TTM_REPO) { $env:TTM_REPO } else { "KilianSen/ttm" }
# a 32-bit PowerShell on 64-bit Windows reports x86; the real architecture is in PROCESSOR_ARCHITEW6432
$procArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$arch = switch ($procArch) { "ARM64" { "arm64" } "AMD64" { "amd64" } default { throw "unsupported architecture $procArch (TTM needs 64-bit Windows)" } }
$name = "ttm-windows-$arch.exe"
$base = "https://github.com/$repo/releases/latest/download"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("ttm-" + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
  $exe = Join-Path $tmp "ttm.exe"
  Invoke-WebRequest "$base/$name" -OutFile $exe -UseBasicParsing
  # Save to a file: GitHub serves it as octet-stream, which Windows PowerShell 5.1 returns as raw bytes
  $sumsFile = Join-Path $tmp "SHA256SUMS"
  Invoke-WebRequest "$base/SHA256SUMS" -OutFile $sumsFile -UseBasicParsing
  $line = Get-Content $sumsFile | Where-Object { $_ -match "\s\*?$([regex]::Escape($name))\s*$" } | Select-Object -First 1
  if (-not $line) { throw "SHA256SUMS has no entry for $name" }
  $want = ($line.Trim() -split "\s+")[0].ToLower()
  $got = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
  if (-not $want -or $want -ne $got) { throw "checksum mismatch for $name (expected $want, got $got)" }
  & $exe install @args
  if ($LASTEXITCODE -ne 0) { throw "ttm install failed" }
  # make `ttm` usable in this window right away (new windows get it from the user PATH)
  $dir = Join-Path $env:LOCALAPPDATA "Programs\ttm"
  if (($env:PATH -split ";") -notcontains $dir) { $env:PATH = "$env:PATH;$dir" }
} finally {
  # antivirus may still hold the downloaded exe; a leftover temp folder is harmless
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

# Install TTM on Windows:  irm https://github.com/KilianSen/ttm/releases/latest/download/install.ps1 | iex
# (to also trust a folder tree:  & ([scriptblock]::Create((irm <url>))) --trust C:\code )
$ErrorActionPreference = "Stop"
$repo = if ($env:TTM_REPO) { $env:TTM_REPO } else { "KilianSen/ttm" }
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
$name = "ttm-windows-$arch.exe"
$base = "https://github.com/$repo/releases/latest/download"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("ttm-" + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
  $exe = Join-Path $tmp "ttm.exe"
  Invoke-WebRequest "$base/$name" -OutFile $exe -UseBasicParsing
  $sums = (Invoke-WebRequest "$base/SHA256SUMS" -UseBasicParsing).Content
  $want = ($sums -split "`n" | Where-Object { $_ -match " $([regex]::Escape($name))$" }) -split " " | Select-Object -First 1
  $got = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
  if ($want -ne $got) { throw "checksum mismatch" }
  & $exe install @args
} finally { Remove-Item -Recurse -Force $tmp }

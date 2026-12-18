<#
SISRC package build (native Windows, no bash required)

Usage:
  double-click ..\package.bat
  powershell -File tools\package.ps1
  powershell -File tools\package.ps1 -ProjectDir E:\Desktop\SISRC -Version 0.0.1 -Pick
  powershell -File tools\package.ps1 -WindowsOnly
  powershell -File tools\package.ps1 -SkipNpmCi
  powershell -File tools\package.ps1 -SkipFrontend

主要流程：
  1) 默认执行 npm ci 和 npm run build:static，将 web\out 安全同步到 internal\server\webui\dist
  2) go build -tags embedui -trimpath -buildvcs=false，并裁剪符号、写入版本号
  3) 使用 PclnPatcher 抹除 pclntab 中的函数名表 / 文件名表
  4) 仅组装明确的发布文件，写 RELEASE.txt 和 SHA256SUMS.txt
  5) 生成 Windows zip、Linux/macOS tar.gz；归档顶层目录与归档同名
#>
[CmdletBinding()]
param(
    [string]$ProjectDir,
    [string]$Version,
    [switch]$Pick,
    [switch]$WindowsOnly,
    [switch]$SkipFrontend,
    [switch]$SkipNpmCi,
    [switch]$Harden,
    [Alias("h")]
    [switch]$Help
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
# 保留调用方代理设置；未设置时使用可访问的 Go 模块镜像，仅限当前打包进程。
if ([string]::IsNullOrWhiteSpace($env:GOPROXY)) { $env:GOPROXY = "https://goproxy.cn,direct" }
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "    $msg" -ForegroundColor Yellow }

function Show-Usage {
    $lines = @(
        "SISRC Windows 原生打包入口",
        "",
        "用法：",
        "  package.bat",
        "  powershell -File tools\package.ps1 [选项]",
        "",
        "选项：",
        "  -ProjectDir <路径>  项目根目录；默认使用本脚本所在 tools 的上一级目录",
        "  -Version <版本>     发布版本；默认读取 web\package.json，失败后读取 cmd\sisrc\main.go",
        "  -Pick               弹出目录选择框，而不是使用默认项目根目录",
        "  -WindowsOnly        只构建 windows/amd64；默认还构建 linux/amd64、darwin/arm64",
        "  -SkipFrontend       跳过前端构建，要求 internal\server\webui\dist 已存在",
        "  -SkipNpmCi          仍构建前端，但跳过 npm ci",
        "  -Harden             显式启用参考版 pclntab 加固（Go 1.26 Linux 实测可能崩溃，默认关闭）",
        "  -Help, -h           显示本帮助",
        "",
        "默认目标：windows/amd64、linux/amd64、darwin/arm64。",
        "产物写入项目 dist 目录。脚本不会复制真实 bin\config.json、bin\jwt.key、data、",
        "node_modules、web\.next 或 web 目录；前端静态资源只通过 embedui 内嵌。"
    )
    Write-Host ($lines -join [Environment]::NewLine)
}

if ($Help) {
    Show-Usage
    return
}

# ---------- 通用路径安全 ----------
function Get-FullPath([string]$Path) {
    return [System.IO.Path]::GetFullPath($Path)
}

function Test-ChildPath {
    param([string]$Root, [string]$Path)
    $rootFull = (Get-FullPath $Root).TrimEnd([char[]]@('\', '/'))
    $pathFull = (Get-FullPath $Path).TrimEnd([char[]]@('\', '/'))
    $prefix = $rootFull + [System.IO.Path]::DirectorySeparatorChar
    return (-not $pathFull.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) -and
        $pathFull.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-NoReparsePoint {
    param([string]$ProjectRoot, [string]$Path)
    $rootFull = (Get-FullPath $ProjectRoot).TrimEnd([char[]]@('\', '/'))
    $current = (Get-FullPath $Path).TrimEnd([char[]]@('\', '/'))
    while ($current.StartsWith($rootFull + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "拒绝通过重解析点清理或替换目录：$current"
            }
        }
        $current = Split-Path -Parent $current
    }
}

function Assert-SafeProjectChild {
    param([string]$ProjectRoot, [string]$Path, [string]$ExpectedRelativePath, [string]$Label)
    $expected = Get-FullPath (Join-Path $ProjectRoot $ExpectedRelativePath)
    $actual = Get-FullPath $Path
    if (-not $actual.Equals($expected, [System.StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-ChildPath -Root $ProjectRoot -Path $actual)) {
        throw "$Label 路径校验失败：$actual"
    }
    Assert-NoReparsePoint -ProjectRoot $ProjectRoot -Path $actual
    return $actual
}

function Assert-SafeDistTarget {
    param([string]$ProjectRoot, [string]$DistRoot, [string]$Path, [string]$Label)
    $actual = Get-FullPath $Path
    $distFull = Get-FullPath $DistRoot
    if (-not (Test-ChildPath -Root $ProjectRoot -Path $distFull) -or
        -not (Test-ChildPath -Root $distFull -Path $actual)) {
        throw "$Label 不在项目 dist 内，拒绝清理：$actual"
    }
    Assert-NoReparsePoint -ProjectRoot $ProjectRoot -Path $actual
    return $actual
}

function Remove-DistTarget {
    param([string]$ProjectRoot, [string]$DistRoot, [string]$Path, [string]$Label, [switch]$Recurse)
    $safe = Assert-SafeDistTarget -ProjectRoot $ProjectRoot -DistRoot $DistRoot -Path $Path -Label $Label
    if (Test-Path -LiteralPath $safe) {
        if ($Recurse) {
            Remove-Item -LiteralPath $safe -Recurse -Force
        } else {
            Remove-Item -LiteralPath $safe -Force
        }
    }
}

# ---------- 1. 定项目目录 ----------
function Test-Project($dir) {
    if ([string]::IsNullOrWhiteSpace($dir)) { return $false }
    return (Test-Path -LiteralPath (Join-Path $dir "go.mod") -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $dir "cmd\sisrc\main.go") -PathType Leaf)
}

function Select-ProjectDir {
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $dlg.Description = "选择 SISRC 项目目录（里面要有 go.mod）"
        $dlg.ShowNewFolderButton = $false
        if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
            throw "没有选择目录，已取消。"
        }
        return $dlg.SelectedPath
    } catch {
        if ($_.Exception.Message -like "*已取消*") { throw }
        Write-Warn2 "图形选择框不可用，请直接输入路径"
        $manual = Read-Host "  项目目录"
        if ([string]::IsNullOrWhiteSpace($manual)) { throw "没有输入目录，已取消。" }
        return $manual.Trim('"', "'", ' ')
    }
}

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$guess = Split-Path -Parent $scriptRoot
if (-not $ProjectDir) {
    if (-not $Pick -and (Test-Project $guess)) {
        $ProjectDir = $guess
    } else {
        Write-Host "请选择要打包的项目目录（需包含 go.mod 和 cmd\sisrc）..." -ForegroundColor Yellow
        $ProjectDir = Select-ProjectDir
    }
}
$ProjectDir = (Resolve-Path -LiteralPath $ProjectDir).Path
if (-not (Test-Project $ProjectDir)) {
    throw "这个目录不像 SISRC 项目：缺少 go.mod 或 cmd\sisrc\main.go。`n目录：$ProjectDir"
}
Write-Host ""
Write-Host "  项目目录  $ProjectDir" -ForegroundColor White

# ---------- 2. 自动确定版本，不要求交互输入 ----------
if ([string]::IsNullOrWhiteSpace($Version)) {
    $packageJson = Join-Path $ProjectDir "web\package.json"
    if (Test-Path -LiteralPath $packageJson -PathType Leaf) {
        try {
            $pkg = Get-Content -LiteralPath $packageJson -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($pkg.PSObject.Properties.Name -contains "version") {
                $Version = [string]$pkg.version
            }
        } catch {
            Write-Warn2 "web\package.json 版本读取失败，将尝试 Go 源码默认值：$($_.Exception.Message)"
        }
    }
}
if ([string]::IsNullOrWhiteSpace($Version)) {
    $mainGo = Join-Path $ProjectDir "cmd\sisrc\main.go"
    $mainText = [System.IO.File]::ReadAllText($mainGo)
    $m = [regex]::Match($mainText, '(?m)^\s*var\s+version\s*=\s*"([^"]+)"')
    if ($m.Success) { $Version = $m.Groups[1].Value }
}
if ([string]::IsNullOrWhiteSpace($Version)) {
    throw "无法自动确定版本：web\package.json 和 cmd\sisrc\main.go 均无有效 version；请显式传入 -Version。"
}
$Version = $Version.Trim()
if ($Version -notmatch '^[0-9A-Za-z][0-9A-Za-z._+-]*$' -or $Version.EndsWith('.')) {
    throw "版本号含不安全字符，不能用于发布文件名：$Version"
}
Write-Host "  版本号    $Version" -ForegroundColor White

# ---------- 3. 查找 go 和 npm ----------
function Find-Go {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $cands = @()
    if ($env:ProgramFiles) { $cands += (Join-Path $env:ProgramFiles "Go\bin\go.exe") }
    $cands += "C:\Go\bin\go.exe"
    if ($env:LOCALAPPDATA) { $cands += (Join-Path $env:LOCALAPPDATA "Programs\Go\bin\go.exe") }
    $cands += "D:\Development\go\bin\go.exe"
    foreach ($c in $cands) { if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) { return $c } }
    return $null
}

function Find-Npm {
    $cmd = Get-Command npm.cmd -ErrorAction SilentlyContinue
    if (-not $cmd) { $cmd = Get-Command npm -ErrorAction SilentlyContinue }
    if ($cmd) { return $cmd.Source }
    return $null
}

$goExe = Find-Go
if (-not $goExe) { throw "找不到 go.exe。请先安装 Go，或把 go 的 bin 目录加进 PATH。" }
Write-Host "  Go        $goExe" -ForegroundColor White

$npmExe = $null
if (-not $SkipFrontend) {
    $npmExe = Find-Npm
    if (-not $npmExe) { throw "找不到 npm。前端静态导出需要 Node.js/npm；如 dist 已准备好，可使用 -SkipFrontend。" }
    Write-Host "  npm       $npmExe" -ForegroundColor White
}

$distRoot = Get-FullPath (Join-Path $ProjectDir "dist")
$webDir = Join-Path $ProjectDir "web"
$webOut = Join-Path $webDir "out"
$embedDist = Join-Path $ProjectDir "internal\server\webui\dist"
$oldCgo = $env:CGO_ENABLED
$oldGoos = $env:GOOS
$oldGoarch = $env:GOARCH

Push-Location $ProjectDir
try {
    $goVer = (& $goExe version) -join " "
    Write-Host "  $goVer" -ForegroundColor DarkGray

    # ---------- 4. 前端静态导出并同步到 go:embed 目录 ----------
    function Invoke-Npm {
        param([string[]]$NpmArgs)
        Push-Location $webDir
        $old = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $log = (& $npmExe @NpmArgs 2>&1 | Out-String).Trim()
        } finally {
            $ErrorActionPreference = $old
            Pop-Location
        }
        if ($log) { Write-Host $log }
        if ($LASTEXITCODE -ne 0) {
            throw "npm $($NpmArgs -join ' ') 失败，退出码 $LASTEXITCODE。"
        }
    }

    if ($SkipFrontend) {
        Write-Step "跳过前端构建"
        if (-not (Test-Path -LiteralPath $embedDist -PathType Container)) {
            throw "指定了 -SkipFrontend，但 internal\server\webui\dist 不存在：$embedDist"
        }
        Write-Ok "使用现有 internal\server\webui\dist"
    } else {
        Write-Step "构建前端静态资源"
        if (-not (Test-Path -LiteralPath (Join-Path $webDir "package.json") -PathType Leaf)) {
            throw "缺少 web\package.json，无法构建前端。"
        }
        if (-not $SkipNpmCi) { Invoke-Npm -NpmArgs @("ci") }
        else { Write-Warn2 "按 -SkipNpmCi 跳过 npm ci" }
        $previousNextExport = $env:NEXT_EXPORT
        try {
            $env:NEXT_EXPORT = "1"
            Invoke-Npm -NpmArgs @("exec", "--", "next", "build", "--webpack")
        } finally {
            $env:NEXT_EXPORT = $previousNextExport
        }
        if (-not (Test-Path -LiteralPath $webOut -PathType Container)) {
            throw "前端构建完成但未生成 web\out：$webOut"
        }

        Write-Step "同步前端到 internal\server\webui\dist"
        $safeEmbedDist = Assert-SafeProjectChild -ProjectRoot $ProjectDir -Path $embedDist `
            -ExpectedRelativePath "internal\server\webui\dist" -Label "前端生成目录"
        if (Test-Path -LiteralPath $safeEmbedDist) {
            Remove-Item -LiteralPath $safeEmbedDist -Recurse -Force
        }
        New-Item -ItemType Directory -Path $safeEmbedDist -Force | Out-Null
        foreach ($item in Get-ChildItem -LiteralPath $webOut -Force) {
            Copy-Item -LiteralPath $item.FullName -Destination $safeEmbedDist -Recurse -Force
        }
        Write-Ok "web\out -> internal\server\webui\dist"
    }

    # ---------- 5. 编译与 PclnPatcher 加固 ----------
    $env:CGO_ENABLED = "0"
    function Build-One {
        param([string]$Goos, [string]$Goarch, [string]$OutFile)
        $env:GOOS = $Goos
        $env:GOARCH = $Goarch
        $ldFlags = "-s -w -buildid= -X main.version=$Version"
        $old = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $goArgs = @(
                "build", "-tags", "embedui", "-trimpath", "-buildvcs=false",
                "-ldflags=$ldFlags", "-o", $OutFile, "./cmd/sisrc"
            )
            $log = (& $goExe @goArgs 2>&1 | Out-String).Trim()
        } finally {
            $ErrorActionPreference = $old
        }
        if ($LASTEXITCODE -ne 0) {
            throw "编译失败（./cmd/sisrc，$Goos/$Goarch）：`n$log"
        }
    }

    # 内联 C#：保留参考 SISRC 的 pclntab funcnametab / filetab 改写逻辑。
    if (-not ("PclnPatcher" -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;

public static class PclnPatcher
{
    static long ReadPtr(byte[] d, int at, int size)
    {
        if (size == 8) return (long)BitConverter.ToUInt64(d, at);
        return (long)BitConverter.ToUInt32(d, at);
    }

    // 返回改写的字节数；-1 表示没找到 pclntab
    public static long Harden(string path)
    {
        byte[] d = File.ReadAllBytes(path);
        int best = -1, ps = 0;
        long bestNfunc = 0;

        uint[] magics = new uint[] { 0xFFFFFFF1u, 0xFFFFFFF0u };
        for (int i = 0; i + 80 < d.Length; i++)
        {
            uint w = BitConverter.ToUInt32(d, i);
            bool hit = false;
            for (int k = 0; k < magics.Length; k++) if (w == magics[k]) { hit = true; break; }
            if (!hit) continue;

            int size = d[i + 7];
            if (size != 4 && size != 8) continue;
            if (i + 8 + 8 * size > d.Length) continue;

            long nfunc = ReadPtr(d, i + 8, size);
            long nfiles = ReadPtr(d, i + 8 + size, size);
            if (nfunc <= 0 || nfunc > 2000000 || nfiles <= 0 || nfiles > 2000000) continue;

            if (nfunc > bestNfunc) { bestNfunc = nfunc; best = i; ps = size; }
        }
        if (best < 0) return -1;

        long funcnameOff = ReadPtr(d, best + 8 + 3 * ps, ps);
        long cuOff       = ReadPtr(d, best + 8 + 4 * ps, ps);
        long filetabOff  = ReadPtr(d, best + 8 + 5 * ps, ps);
        long pctabOff    = ReadPtr(d, best + 8 + 6 * ps, ps);

        long fnStart = best + funcnameOff;
        long fnEnd   = best + Math.Min(cuOff, Math.Min(filetabOff, pctabOff));
        long ftStart = best + filetabOff;
        long ftEnd   = best + pctabOff;

        if (fnStart < 0 || fnEnd > d.Length || fnStart >= fnEnd) return -1;
        if (ftStart < 0 || ftEnd > d.Length || ftStart >= ftEnd) return -1;

        // 固定随机种子：同一份二进制每次打出来的结果一致
        uint seed = 2166136261;
        for (int i = 0; i < 4096 && i < d.Length; i++) { seed = (seed ^ d[i]) * 16777619; }
        Random rnd = new Random((int)seed);

        byte[] alpha = System.Text.Encoding.ASCII.GetBytes("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");

        // 函数名表：全部字符换掉，保留 0 分隔
        for (long i = fnStart; i < fnEnd; i++)
        {
            byte b = d[i];
            if (b == 0 || b < 0x20 || b > 0x7E) continue;
            d[i] = alpha[rnd.Next(alpha.Length)];
        }

        // 文件名表：保留路径分隔符与数字，其余换掉
        for (long i = ftStart; i < ftEnd; i++)
        {
            byte b = d[i];
            if (b == 0 || b < 0x20 || b > 0x7E) continue;
            if (b == '/' || b == '\\' || b == '.' || b == '_' || b == '-' || b == ':' || (b >= '0' && b <= '9')) continue;
            d[i] = alpha[rnd.Next(alpha.Length)];
        }

        File.WriteAllBytes(path, d);
        return fnEnd - fnStart + (ftEnd - ftStart);
    }
}
'@
    }

    function Harden-Exe {
        param([string]$Path)
        $name = Split-Path $Path -Leaf
        if (-not $Harden) {
            Write-Warn2 "${name}：默认跳过 pclntab 加固；Go 1.26 Linux 实测加固后可能崩溃"
            return $false
        }
        $n = [PclnPatcher]::Harden($Path)
        if ($n -lt 0) {
            Write-Warn2 "${name}：没找到可处理的 pclntab，未执行函数名/文件名表抹除"
            return $false
        }
        Write-Ok "${name}：已抹除函数名/文件名表（$([math]::Round($n/1KB)) KB）；故障堆栈可读性可能降低"
        return $true
    }

    function New-ReleaseDirectory {
        param([string]$Name)
        $dir = Join-Path (Join-Path $distRoot "release") $Name
        Remove-DistTarget -ProjectRoot $ProjectDir -DistRoot $distRoot -Path $dir -Label "发布暂存目录 $Name" -Recurse
        New-Item -ItemType Directory -Path (Join-Path $dir "bin") -Force | Out-Null
        return $dir
    }

    # 只复制 skills；明确排除依赖、数据、真实配置/密钥及重解析点。
    function Copy-SkillsTree {
        param([string]$Source, [string]$Destination)
        New-Item -ItemType Directory -Path $Destination -Force | Out-Null
        foreach ($item in Get-ChildItem -LiteralPath $Source -Force) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Write-Warn2 "跳过 skills 中的重解析点：$($item.FullName)"
                continue
            }
            if ($item.PSIsContainer) {
                if ($item.Name -in @("node_modules", "data", ".next")) {
                    Write-Warn2 "跳过禁止打包的目录：$($item.FullName)"
                    continue
                }
                Copy-SkillsTree -Source $item.FullName -Destination (Join-Path $Destination $item.Name)
            } else {
                if ($item.Name -in @("config.json", "jwt.key")) {
                    Write-Warn2 "跳过禁止打包的文件：$($item.FullName)"
                    continue
                }
                Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $Destination $item.Name) -Force
            }
        }
    }

    function Copy-CommonFiles {
        param([string]$Dir)
        $example = Join-Path $ProjectDir "bin\config.example.json"
        $skills = Join-Path $ProjectDir "skills"
        if (-not (Test-Path -LiteralPath $example -PathType Leaf)) { throw "缺少 bin\config.example.json。" }
        if (-not (Test-Path -LiteralPath $skills -PathType Container)) { throw "缺少 skills 目录。" }
        Copy-Item -LiteralPath $example -Destination (Join-Path $Dir "bin\config.example.json") -Force
        Copy-SkillsTree -Source $skills -Destination (Join-Path $Dir "skills")
        # MPL-2.0 对应源码与兼容补丁随发布包提供。
        $openVPNSource = Join-Path $ProjectDir "internal\third_party\go-openvpn"
        if (Test-Path -LiteralPath $openVPNSource -PathType Container) {
            $thirdPartyDir = Join-Path $Dir "internal\third_party"
            New-Item -ItemType Directory -Path $thirdPartyDir -Force | Out-Null
            Copy-Item -LiteralPath $openVPNSource -Destination (Join-Path $thirdPartyDir "go-openvpn") -Recurse -Force
        }
        $notices = Join-Path $ProjectDir "docs\THIRD_PARTY_NOTICES.md"
        if (Test-Path -LiteralPath $notices -PathType Leaf) {
            $docsDir = Join-Path $Dir "docs"
            New-Item -ItemType Directory -Path $docsDir -Force | Out-Null
            Copy-Item -LiteralPath $notices -Destination (Join-Path $docsDir "THIRD_PARTY_NOTICES.md") -Force
        }
        $readme = Join-Path $ProjectDir "README.md"
        if (Test-Path -LiteralPath $readme -PathType Leaf) {
            Copy-Item -LiteralPath $readme -Destination (Join-Path $Dir "README.md") -Force
        }
        # 不复制整个 bin 或 web；尤其不会触碰 bin\config.json、bin\jwt.key、data、node_modules、web\.next。
    }

    function Write-AsciiFile {
        param([string]$Path, [string[]]$Lines)
        [System.IO.File]::WriteAllText($Path, (($Lines -join "`r`n") + "`r`n"), [System.Text.Encoding]::ASCII)
    }

    function Add-WindowsScripts {
        param([string]$BinDir)
        # 若项目提供专用的 run-sisrc.cmd 则原样使用，否则生成仅运行后端的守护入口。
        $sourceRun = Join-Path $ProjectDir "bin\run-sisrc.cmd"
        $runPath = Join-Path $BinDir "run-sisrc.cmd"
        if (Test-Path -LiteralPath $sourceRun -PathType Leaf) {
            Copy-Item -LiteralPath $sourceRun -Destination $runPath -Force
        } else {
            Write-AsciiFile -Path $runPath -Lines @(
                '@echo off',
                'setlocal EnableExtensions',
                'cd /d "%~dp0\.."',
                'set "SISRC_EXE=%~dp0sisrc.exe"',
                'if not exist "%SISRC_EXE%" (',
                '    echo [x] sisrc.exe not found: "%SISRC_EXE%"',
                '    exit /b 1',
                ')',
                'set "DELAY=1"',
                ':run',
                '"%SISRC_EXE%" -data "%CD%\data" %*',
                'set "RC=%ERRORLEVEL%"',
                'if "%RC%"=="0" exit /b 0',
                'if "%RC%"=="75" (',
                '    set "DELAY=1"',
                '    goto run',
                ')',
                'echo [!] sisrc exited with code %RC%; restarting in %DELAY%s...',
                'timeout /t %DELAY% /nobreak >nul',
                'set /a DELAY=DELAY*2',
                'if %DELAY% GTR 60 set "DELAY=60"',
                'goto run'
            )
        }
    }

    function Write-ReleaseNotes {
        param([string]$Dir, [string]$Platform, [string]$Goos, [bool]$Hardened)
        if ($Goos -eq "windows") {
            $startText = "Windows：运行 bin\run-sisrc.cmd，默认监听 127.0.0.1:5173。"
            $binaryText = "bin\sisrc.exe"
        } else {
            $startText = "Linux/macOS：运行 ./bin/run-sisrc.sh；若使用系统 tar 打包，请先 chmod +x bin/sisrc bin/run-sisrc.sh。"
            $binaryText = "bin/sisrc"
        }
        if (-not $Harden) {
            $hardenText = "默认未执行 pclntab 加固（Go 1.26 Linux 实测加固后可能崩溃）；可使用 -Harden 显式启用。"
        } elseif ($Hardened) {
            $hardenText = "PclnPatcher 已抹除 $binaryText 的 pclntab 函数名表与文件名表。"
        } else {
            $hardenText = "PclnPatcher 未找到可处理的 pclntab，本次未抹除函数名表与文件名表。"
        }
        $rel = @(
            "SISRC $Version 发布包（$Platform）",
            "========================================",
            "",
            "构建日期：$(Get-Date -Format 'yyyy-MM-dd')",
            "启动：$startText",
            "配置：复制 bin\config.example.json 为 bin\config.json 后填写数据库；也可用 SISRC_PG_DSN。",
            "前端：已通过 -tags embedui 内嵌，无需 web 目录、Node.js 或 node_modules。",
            "",
            "构建与加固",
            "----------",
            "CGO_ENABLED=0；-tags embedui -trimpath -buildvcs=false。",
            "链接参数：-s -w -buildid= -X main.version=$Version。",
            $hardenText,
            "若启用该加固，函数名/文件名表会被抹除，可能降低 panic 或故障堆栈中函数名、源文件信息的可读性；诊断时请保留未加固构建。未加壳。",
            "",
            "安全边界",
            "--------",
            "发布包不包含真实 bin\config.json、bin\jwt.key、data、node_modules、web\.next 或任何真实凭据。",
            "",
            "SHA256",
            "------",
            "SHA256SUMS.txt 覆盖除该清单自身外的全部发布文件；在包根目录执行 sha256sum -c SHA256SUMS.txt。"
        )
        $utf8Bom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText((Join-Path $Dir "RELEASE.txt"), (($rel -join "`r`n") + "`r`n"), $utf8Bom)
    }

    function Write-Checksums {
        param([string]$Dir)
        $sumPath = Join-Path $Dir "SHA256SUMS.txt"
        $root = (Get-FullPath $Dir).TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
        $lines = @()
        $files = Get-ChildItem -LiteralPath $Dir -Recurse -Force -File |
            Where-Object { -not $_.FullName.Equals($sumPath, [System.StringComparison]::OrdinalIgnoreCase) } |
            Sort-Object FullName
        foreach ($f in $files) {
            $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $rel = $f.FullName.Substring($root.Length).Replace('\', '/')
            $lines += "$hash  $rel"
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($sumPath, (($lines -join "`n") + "`n"), $utf8NoBom)
    }

    # Windows
    Write-Step "编译 Windows 版（windows/amd64）"
    $winName = "sisrc-$Version-windows-amd64"
    $winDir = New-ReleaseDirectory -Name $winName
    $winBin = Join-Path $winDir "bin"
    Build-One -Goos "windows" -Goarch "amd64" -OutFile (Join-Path $winBin "sisrc.exe")
    Write-Ok "sisrc.exe"
    $winHardened = Harden-Exe -Path (Join-Path $winBin "sisrc.exe")
    Write-Step "组装 Windows 包"
    Copy-CommonFiles -Dir $winDir
    Add-WindowsScripts -BinDir $winBin
    Write-ReleaseNotes -Dir $winDir -Platform "Windows x64" -Goos "windows" -Hardened $winHardened
    Write-Checksums -Dir $winDir
    Write-Ok "bin\sisrc.exe、run-sisrc.cmd、示例配置、skills 与校验文件已就位"

    $linDir = $null
    $armDir = $null
    if (-not $WindowsOnly) {
        # Linux
        Write-Step "编译 Linux 版（linux/amd64）"
        $linName = "sisrc-$Version-linux-amd64"
        $linDir = New-ReleaseDirectory -Name $linName
        $linBin = Join-Path $linDir "bin"
        Build-One -Goos "linux" -Goarch "amd64" -OutFile (Join-Path $linBin "sisrc")
        Write-Ok "sisrc (linux/amd64)"
        $linHardened = Harden-Exe -Path (Join-Path $linBin "sisrc")
        Copy-CommonFiles -Dir $linDir
        $runSh = Join-Path $ProjectDir "bin\run-sisrc.sh"
        if (-not (Test-Path -LiteralPath $runSh -PathType Leaf)) { throw "缺少 bin\run-sisrc.sh。" }
        Copy-Item -LiteralPath $runSh -Destination (Join-Path $linBin "run-sisrc.sh") -Force
        Write-ReleaseNotes -Dir $linDir -Platform "Linux x64" -Goos "linux" -Hardened $linHardened
        Write-Checksums -Dir $linDir

        # macOS arm64
        Write-Step "编译 macOS 版（darwin/arm64）"
        $armName = "sisrc-$Version-darwin-arm64"
        $armDir = New-ReleaseDirectory -Name $armName
        $armBin = Join-Path $armDir "bin"
        Build-One -Goos "darwin" -Goarch "arm64" -OutFile (Join-Path $armBin "sisrc")
        Write-Ok "sisrc (darwin/arm64)"
        $armHardened = Harden-Exe -Path (Join-Path $armBin "sisrc")
        Copy-CommonFiles -Dir $armDir
        Copy-Item -LiteralPath $runSh -Destination (Join-Path $armBin "run-sisrc.sh") -Force
        Write-ReleaseNotes -Dir $armDir -Platform "macOS arm64" -Goos "darwin" -Hardened $armHardened
        Write-Checksums -Dir $armDir
    }

    # ---------- 6. 压缩；归档顶层目录就是 $Name ----------
    Write-Step "压缩"
    $artifacts = @()
    $winZip = Join-Path $distRoot "$winName.zip"
    Remove-DistTarget -ProjectRoot $ProjectDir -DistRoot $distRoot -Path $winZip -Label "Windows 归档"
    Compress-Archive -LiteralPath $winDir -DestinationPath $winZip -CompressionLevel Optimal
    $artifacts += $winZip
    Write-Ok "$winName.zip  $([math]::Round((Get-Item -LiteralPath $winZip).Length / 1MB, 1)) MB"

    if (-not $WindowsOnly) {
        # 有 Python 就明确写入 755/644；否则退回 Windows 自带 tar，并在说明中提示执行位。
        $pyExe = $null
        foreach ($candidate in @("python", "python3", "py")) {
            $candidateCmd = Get-Command $candidate -ErrorAction SilentlyContinue
            if ($candidateCmd) { $pyExe = $candidateCmd.Source; break }
        }
        $pyCode = @'
import os, sys, tarfile
base, out, name = sys.argv[1], sys.argv[2], sys.argv[3]
executables = {"sisrc", "run-sisrc.sh"}
with tarfile.open(out, "w:gz") as t:
    for dp, dns, fs in os.walk(base):
        dns.sort()
        for f in sorted(fs):
            p = os.path.join(dp, f)
            rel = os.path.join(name, os.path.relpath(p, base)).replace("\\", "/")
            ti = t.gettarinfo(p, arcname=rel)
            ti.mode = 0o755 if f in executables else 0o644
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            with open(p, "rb") as fh:
                t.addfile(ti, fh)
'@

        function Pack-TarGz {
            param([string]$SrcDir, [string]$Name, [string]$Label)
            $out = Join-Path $distRoot "$Name.tar.gz"
            Remove-DistTarget -ProjectRoot $ProjectDir -DistRoot $distRoot -Path $out -Label "$Label 归档"
            $packed = $false
            if ($pyExe) {
                $old = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    $pyLog = ($pyCode | & $pyExe - $SrcDir $out $Name 2>&1 | Out-String).Trim()
                } finally {
                    $ErrorActionPreference = $old
                }
                if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $out -PathType Leaf)) {
                    $packed = $true
                } else {
                    Write-Warn2 "Python tar 打包失败（$Label），将尝试系统 tar：$pyLog"
                    Remove-DistTarget -ProjectRoot $ProjectDir -DistRoot $distRoot -Path $out -Label "$Label 不完整归档"
                }
            }
            if (-not $packed) {
                $tarExe = Join-Path $env:SystemRoot "System32\tar.exe"
                if (-not (Test-Path -LiteralPath $tarExe -PathType Leaf)) {
                    throw "找不到可用的 Python 或 tar.exe，无法生成 $Label tar.gz。"
                }
                $parent = Split-Path $SrcDir -Parent
                $old = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    $tarLog = (& $tarExe -czf $out -C $parent $Name 2>&1 | Out-String).Trim()
                } finally {
                    $ErrorActionPreference = $old
                }
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $out -PathType Leaf)) {
                    throw "tar 打包失败（$Label）：$tarLog"
                }
                Write-Warn2 "$Label 使用系统 tar：解压后请 chmod +x bin/sisrc bin/run-sisrc.sh"
                $packed = $true
            }
            Write-Ok "$Name.tar.gz  $([math]::Round((Get-Item -LiteralPath $out).Length / 1MB, 1)) MB"
            return $out
        }

        $linName = "sisrc-$Version-linux-amd64"
        $armName = "sisrc-$Version-darwin-arm64"
        $artifacts += Pack-TarGz -SrcDir $linDir -Name $linName -Label "Linux"
        $artifacts += Pack-TarGz -SrcDir $armDir -Name $armName -Label "macOS"
    }

    # ---------- 7. 收尾 ----------
    Write-Host ""
    Write-Host "打包完成" -ForegroundColor Green
    Write-Host "  输出去向  $distRoot" -ForegroundColor White
    foreach ($artifact in $artifacts) {
        $f = Get-Item -LiteralPath $artifact
        Write-Host ("    {0,-50} {1,8:N1} MB" -f $f.Name, ($f.Length / 1MB)) -ForegroundColor Gray
    }
    Write-Host ""
}
finally {
    $env:CGO_ENABLED = $oldCgo
    $env:GOOS = $oldGoos
    $env:GOARCH = $oldGoarch
    Pop-Location
}

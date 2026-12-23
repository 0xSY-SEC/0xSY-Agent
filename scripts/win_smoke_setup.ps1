<#
.SYNOPSIS
    Windows 原生环境冒烟测试准备脚本：创建独立 .venv-win 并运行 smoke_test.py
.DESCRIPTION
    仅用于 Windows；不会触碰 WSL 侧的 .venv 目录。脚本内不包含任何密钥。
#>
[CmdletBinding()]
param(
    [string]$BrowserDir = "D:\开发\0xSY-Agent\browser",
    [string]$VenvDir = "",
    [string]$PythonVersion = "",
    [switch]$SkipInstall,
    [switch]$Headed,
    [switch]$InstallUv,
    [switch]$RunExt
)

$ErrorActionPreference = 'Stop'

# 开始横幅
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "[win_smoke_setup] 开始：Windows 冒烟测试环境准备" -ForegroundColor Cyan
Write-Host "[win_smoke_setup] 浏览器目录: $BrowserDir" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# Windows 独立虚拟环境路径（不要用 .venv，避免覆盖 WSL 环境）；可通过 -VenvDir 指定临时目录
if ([string]::IsNullOrWhiteSpace($VenvDir)) {
    $VenvDir = Join-Path $BrowserDir '.venv-win'
}
$VenvPython = Join-Path $VenvDir 'Scripts\python.exe'

# 定位 uv.exe：先查 PATH，再查常见安装位置
function Resolve-Uv {
    $cmd = Get-Command uv.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $cmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

$uvExe = Resolve-Uv
if (-not $uvExe) {
    $candidates = @(
        (Join-Path $HOME '.local\bin\uv.exe'),
        (Join-Path $env:USERPROFILE '.local\bin\uv.exe')
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) {
            # 已存在则临时加入当前进程 PATH
            $env:Path = "$HOME\.local\bin;" + $env:Path
            $uvExe = $c
            break
        }
    }
}

if (-not $uvExe) {
    if ($InstallUv) {
        Write-Host "[win_smoke_setup] 未找到 uv，正在通过官方脚本安装..." -ForegroundColor Yellow
        # 仅在显式传入 -InstallUv 时才联网安装
        Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
        # 官方脚本默认安装到 $HOME\.local\bin，但不一定立即更新当前进程 PATH
        $uvExe = Resolve-Uv
        if (-not $uvExe) {
            $userUv = Join-Path $HOME '.local\bin\uv.exe'
            if (Test-Path -LiteralPath $userUv) {
                $env:Path = "$HOME\.local\bin;" + $env:Path
                $uvExe = $userUv
            }
        }
    }
    if (-not $uvExe) {
        Write-Error ("未找到 uv.exe，请先手动安装 uv：`n" +
            "  powershell -ExecutionPolicy ByPass -c `"irm https://astral.sh/uv/install.ps1 | iex`"`n" +
            "安装后重新运行本脚本，或传入 -InstallUv。")
        exit 1
    }
}

Write-Host "[win_smoke_setup] 使用 uv: $uvExe" -ForegroundColor DarkGray

if ($SkipInstall) {
    # 跳过安装：要求已有解释器
    Write-Host "[win_smoke_setup] -SkipInstall 生效，跳过 uv sync 与浏览器下载" -ForegroundColor Yellow
    if (-not (Test-Path -LiteralPath $VenvPython)) {
        Write-Error "已指定 -SkipInstall，但未找到解释器: $VenvPython"
        exit 1
    }
}
else {
    if (-not (Test-Path -LiteralPath $BrowserDir)) {
        New-Item -ItemType Directory -Path $BrowserDir -Force | Out-Null
    }

    # PyPI 源：默认官方，可用环境变量 OXSY_PYPI_INDEX 覆盖为镜像
    $IndexUrl = if ($env:OXSY_PYPI_INDEX) { $env:OXSY_PYPI_INDEX } else { 'https://pypi.org/simple' }

    # 1) 创建独立的 Windows venv 目录（默认 .venv-win，可用 -VenvDir 覆盖到临时目录）
    Write-Host "[win_smoke_setup] 创建虚拟环境: $VenvDir" -ForegroundColor Cyan
    $venvArgs = @('venv', $VenvDir)
    if (-not [string]::IsNullOrWhiteSpace($PythonVersion)) { $venvArgs += @('--python', $PythonVersion) }
    & $uvExe @venvArgs
    if ($LASTEXITCODE -ne 0) { Write-Error "uv venv 失败，退出码 $LASTEXITCODE"; exit 1 }
    if (-not (Test-Path -LiteralPath $VenvPython)) { Write-Error "未找到解释器: $VenvPython"; exit 1 }

    # 2) 安装 browser-use 与 websockets
    Write-Host "[win_smoke_setup] 安装 browser-use==0.13.14 与 websockets" -ForegroundColor Cyan
    & $uvExe pip install --python $VenvPython --index-url $IndexUrl "browser-use==0.13.14" "websockets>=14,<17"
    if ($LASTEXITCODE -ne 0) { Write-Error "安装 browser-use 失败，退出码 $LASTEXITCODE"; exit 1 }

    # 3) 安装 playwright 并下载 Windows 版 Chromium
    Write-Host "[win_smoke_setup] 安装 playwright==1.66.1" -ForegroundColor Cyan
    & $uvExe pip install --python $VenvPython --index-url $IndexUrl "playwright==1.66.1"
    if ($LASTEXITCODE -ne 0) { Write-Error "安装 playwright 失败，退出码 $LASTEXITCODE"; exit 1 }

    # 4) 以可编辑方式安装本地 oxsy_browser 包（--no-deps，不重复解析依赖），
    #    否则 smoke_test.py 在临时 cwd 下执行 `python -m oxsy_browser` 会找不到模块。
    Write-Host "[win_smoke_setup] 安装本地 oxsy_browser 包 (editable, --no-deps)" -ForegroundColor Cyan
    & $uvExe pip install --python $VenvPython --no-deps -e $BrowserDir
    if ($LASTEXITCODE -ne 0) { Write-Error "安装 oxsy-browser 失败，退出码 $LASTEXITCODE"; exit 1 }

    # Chromium 下载镜像：默认 npmmirror，可用环境变量覆盖
    if (-not $env:PLAYWRIGHT_DOWNLOAD_HOST) {
        $env:PLAYWRIGHT_DOWNLOAD_HOST = 'https://cdn.npmmirror.com/binaries/playwright'
    }
    Write-Host "[win_smoke_setup] 下载 Chromium，镜像: $env:PLAYWRIGHT_DOWNLOAD_HOST" -ForegroundColor Cyan
    & $VenvPython -m playwright install chromium
    if ($LASTEXITCODE -ne 0) { Write-Error "playwright install chromium 失败，退出码 $LASTEXITCODE"; exit 1 }
}

# 输出解释器与 Chromium 目录信息
Write-Host "[win_smoke_setup] Python: $VenvPython" -ForegroundColor DarkGray
$playwrightCache = if ($env:PLAYWRIGHT_BROWSERS_PATH) { $env:PLAYWRIGHT_BROWSERS_PATH } else { Join-Path $env:LOCALAPPDATA 'ms-playwright' }
Write-Host "[win_smoke_setup] Chromium 目录: $playwrightCache" -ForegroundColor DarkGray

# 设置无头/有头模式（仅当 smoke_test.py 支持该环境变量时生效）
$env:OXSY_SMOKE_HEADLESS = if ($Headed) { '0' } else { '1' }
Write-Host "[win_smoke_setup] OXSY_SMOKE_HEADLESS=$env:OXSY_SMOKE_HEADLESS" -ForegroundColor DarkGray

$smokeTest = Join-Path $BrowserDir 'smoke_test.py'
if (-not (Test-Path -LiteralPath $smokeTest)) {
    Write-Error "未找到冒烟测试脚本: $smokeTest"
    exit 1
}

Write-Host "[win_smoke_setup] 运行冒烟测试: $smokeTest" -ForegroundColor Cyan
& $VenvPython $smokeTest
$exitCode = $LASTEXITCODE

if ($exitCode -eq 0 -and $RunExt) {
    $smokeTestExt = Join-Path $BrowserDir 'smoke_test_ext.py'
    Write-Host "[win_smoke_setup] 运行增量冒烟测试: $smokeTestExt" -ForegroundColor Cyan
    & $VenvPython $smokeTestExt
    $exitCode = $LASTEXITCODE
}

# 结束横幅
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "[win_smoke_setup] 结束，退出码: $exitCode" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
exit $exitCode

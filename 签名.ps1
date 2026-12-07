# 给 批量TCPing.exe / tcping-cli.exe 签名，用于消除 SmartScreen“已保护你的电脑”弹窗。
# 可直接双击 一键修复弹窗.bat，或右键本文件 → 使用 PowerShell 运行。
#
# 说明：
#  - 私钥只存在于“第一次生成证书的那台电脑”（Cert:\CurrentUser\My）；换电脑无法重新签名。
#  - 证书必须同时安装在“受信任的根证书颁发机构”，签名才会是 Valid（本脚本会自动尝试安装，
#    安装时 Windows 会弹一次安全警告，请点“是”）。
#  - 每次重新编译 exe 后签名都会失效，需要再运行一次本脚本。

$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $dir '批量TCPing.exe'
$cli = Join-Path $dir 'tcping-cli.exe'
$cerPath = Join-Path $dir '代码签名证书.cer'

Write-Host '=== 查找本机代码签名证书 ==='
$cert = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.Subject -like '*BatchTcping*' -and $_.HasPrivateKey } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1

if (-not $cert) {
    Write-Host '未找到带私钥的证书（私钥只存在于生成证书的那台电脑）。'
    Write-Host '这台电脑无法重新签名，请改用 启动.vbs 启动，或关闭 SmartScreen 的“检查应用和文件”。'
    exit 1
}

Write-Host ("证书：{0}" -f $cert.Subject)
Write-Host ("指纹：{0}" -f $cert.Thumbprint)

# 确保证书链可信
$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
if (-not $chain.Build($cert)) {
    Write-Host ''
    Write-Host '证书尚未被信任，正在安装到“受信任的根证书颁发机构”…'
    Write-Host '接下来会弹出 Windows 安全警告，请点“是”。'
    if (-not (Test-Path $cerPath)) {
        Export-Certificate -Cert $cert -FilePath $cerPath -Type CERT | Out-Null
    }
    certutil -user -addstore -f Root $cerPath | Out-Null
    $chain.Reset()
    if (-not $chain.Build($cert)) {
        Write-Host ''
        Write-Host '证书仍不可信，请手动安装：双击 代码签名证书.cer → 安装证书 → 当前用户 → 浏览 → 受信任的根证书颁发机构 → 完成。'
        Write-Host '然后再运行一次本脚本。'
        exit 2
    }
    Write-Host '证书已信任。'
}

foreach ($file in @($exe, $cli)) {
    if (-not (Test-Path $file)) { continue }
    $sig = Set-AuthenticodeSignature -FilePath $file -Certificate $cert -HashAlgorithm SHA256
    Write-Host ("{0} -> {1}" -f (Split-Path $file -Leaf), $sig.Status)
    if ($sig.Status -ne 'Valid') { Write-Host ("   {0}" -f $sig.StatusMessage) }
}

Write-Host ''
Write-Host '完成。现在直接双击 批量TCPing.exe 也不会再弹 SmartScreen。'

$ErrorActionPreference = "Stop"

$Version = "1.5.0"
$AppName = "WiFi修复助手"
$compiler = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$root = $PSScriptRoot
$outputDir = Join-Path $root "dist"
$output = Join-Path $outputDir "$AppName-v$Version.exe"
$manifest = Join-Path $root "src\app.manifest"
$assemblyInfo = Join-Path $root "src\AssemblyInfo.cs"

if (-not (Test-Path -LiteralPath $compiler)) {
    throw "找不到 .NET Framework C# 编译器: $compiler"
}

$assemblyInfoText = @"
using System.Reflection;

[assembly: AssemblyTitle("$AppName")]
[assembly: AssemblyDescription("Windows Wi-Fi 诊断、断流观察与连接恢复工具")]
[assembly: AssemblyProduct("$AppName")]
[assembly: AssemblyVersion("$Version.0")]
[assembly: AssemblyFileVersion("$Version.0")]
"@
[System.IO.File]::WriteAllText($assemblyInfo, $assemblyInfoText, (New-Object System.Text.UTF8Encoding($true)))

New-Item -ItemType Directory -Path $outputDir -Force | Out-Null

$sources = @(
    (Join-Path $root "src\WifiNative.cs"),
    (Join-Path $root "src\WifiHealth.cs"),
    (Join-Path $root "src\WifiHistory.cs"),
    (Join-Path $root "src\WifiController.cs"),
    (Join-Path $root "src\MainForm.cs"),
    (Join-Path $root "src\Program.cs"),
    $assemblyInfo
)

& $compiler `
    /nologo `
    /target:winexe `
    /platform:anycpu `
    /optimize+ `
    /codepage:65001 `
    /win32manifest:$manifest `
    /out:$output `
    /reference:System.dll `
    /reference:System.Core.dll `
    /reference:System.Drawing.dll `
    /reference:System.Management.dll `
    /reference:System.Web.Extensions.dll `
    /reference:System.Windows.Forms.dll `
    /reference:System.Xml.dll `
    $sources

if ($LASTEXITCODE -ne 0) {
    throw "编译失败，退出码: $LASTEXITCODE"
}

Write-Host ""
Write-Host "$AppName v$Version 构建成功："
Get-Item -LiteralPath $output | Select-Object FullName, Length, LastWriteTime

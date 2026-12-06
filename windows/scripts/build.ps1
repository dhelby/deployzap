param(
    [string]$Configuration = "Release",
    [string]$OutputDirectory = "artifacts/win-x64"
)

$ErrorActionPreference = "Stop"
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw "Build the WinUI application on Windows 11 x64." }

$Root = Split-Path -Parent $PSScriptRoot
$Solution = Join-Path $Root "DeployZap.slnx"
$App = Join-Path $Root "src/DeployZap.App/DeployZap.App.csproj"
$Tests = Join-Path $Root "tests/DeployZap.Core.Tests/DeployZap.Core.Tests.csproj"
$Output = Join-Path $Root $OutputDirectory

Push-Location $Root
try {
    dotnet restore $Solution
    if ($LASTEXITCODE -ne 0) { throw "Restore failed." }
    dotnet test $Tests --configuration $Configuration --no-restore
    if ($LASTEXITCODE -ne 0) { throw "Core tests failed." }
    dotnet publish $App --configuration $Configuration --runtime win-x64 --self-contained true `
        -p:WindowsPackageType=None -p:WindowsAppSDKSelfContained=true -p:PublishSingleFile=false `
        --output $Output
    if ($LASTEXITCODE -ne 0) { throw "Publish failed." }
    Write-Host "DeployZap published to $Output"
}
finally {
    Pop-Location
}

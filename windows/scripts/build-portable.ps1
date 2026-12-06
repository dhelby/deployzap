param(
    [string]$Configuration = "Release",
    [string]$OutputDirectory = "artifacts/portable-win-x64"
)

$ErrorActionPreference = "Stop"
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw "Build the portable WinUI application on Windows 11 x64." }

$Root = Split-Path -Parent $PSScriptRoot
$Solution = Join-Path $Root "DeployZap.slnx"
$App = Join-Path $Root "src/DeployZap.App/DeployZap.App.csproj"
$Askpass = Join-Path $Root "src/DeployZap.Askpass/DeployZap.Askpass.csproj"
$Tests = Join-Path $Root "tests/DeployZap.Core.Tests/DeployZap.Core.Tests.csproj"
$Output = Join-Path $Root $OutputDirectory
$Exe = Join-Path $Output "DeployZap.exe"
$AskpassOut = Join-Path $Root "artifacts/askpass-selfcontained"
$AskpassExe = Join-Path $AskpassOut "DeployZap.Askpass.exe"

Push-Location $Root
try {
    dotnet restore $Solution
    if ($LASTEXITCODE -ne 0) { throw "Restore failed." }
    dotnet test $Tests --configuration $Configuration --no-restore
    if ($LASTEXITCODE -ne 0) { throw "Core tests failed." }
    if (Test-Path $AskpassOut) { Remove-Item -Recurse -Force $AskpassOut }
    dotnet publish $Askpass --configuration $Configuration --runtime win-x64 --self-contained true `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
        -p:DebugType=embedded -p:DebugSymbols=false --output $AskpassOut
    if ($LASTEXITCODE -ne 0) { throw "Askpass publish failed." }
    if (-not (Test-Path $AskpassExe -PathType Leaf)) { throw "DeployZap.Askpass.exe was not created." }
    dotnet publish $App --configuration $Configuration --runtime win-x64 --self-contained true `
        -p:WindowsPackageType=None -p:WindowsAppSDKSelfContained=true -p:EnableMsixTooling=true `
        -p:PublishSingleFile=true -p:IncludeAllContentForSelfExtract=true `
        -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=embedded `
        "-p:AskpassBundlePath=$AskpassExe" --output $Output
    if ($LASTEXITCODE -ne 0) { throw "Portable publish failed." }
    if (-not (Test-Path $Exe -PathType Leaf)) { throw "DeployZap.exe was not created." }
    Write-Host "Portable EXE created: $Exe"
}
finally {
    Pop-Location
}

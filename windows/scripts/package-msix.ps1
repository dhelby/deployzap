param(
    [Parameter(Mandatory = $true)][string]$CertificatePath,
    [Parameter(Mandatory = $true)][System.Security.SecureString]$CertificatePassword,
    [string]$Configuration = "Release",
    [string]$OutputDirectory = "artifacts/msix"
)

$ErrorActionPreference = "Stop"
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw "MSIX packaging requires Windows 11 x64." }
$CertificatePath = (Resolve-Path $CertificatePath).Path
$Root = Split-Path -Parent $PSScriptRoot
$App = Join-Path $Root "src/DeployZap.App/DeployZap.App.csproj"
$Output = Join-Path $Root $OutputDirectory
$Password = [System.Net.NetworkCredential]::new("", $CertificatePassword).Password

Push-Location $Root
try {
    dotnet publish $App --configuration $Configuration --runtime win-x64 --self-contained true `
        -p:WindowsPackageType=MSIX -p:WindowsAppSDKSelfContained=true `
        -p:AppxPackageDir="$Output/" -p:GenerateAppxPackageOnBuild=true `
        -p:AppxPackageSigningEnabled=true -p:PackageCertificateKeyFile="$CertificatePath" `
        -p:PackageCertificatePassword="$Password"
    if ($LASTEXITCODE -ne 0) { throw "MSIX packaging failed." }
    Write-Host "Signed MSIX created in $Output"
}
finally {
    $Password = $null
    Pop-Location
}

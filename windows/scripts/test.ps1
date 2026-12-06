param([string]$Configuration = "Release")

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Tests = Join-Path $Root "tests/DeployZap.Core.Tests/DeployZap.Core.Tests.csproj"
dotnet test $Tests --configuration $Configuration
if ($LASTEXITCODE -ne 0) { throw "Tests failed." }

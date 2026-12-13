# Run after build.cmd and test.cmd. Use a local Microsoft Artifact Signing profile.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^https://[a-z0-9]+\.codesigning\.azure\.net/?$')][string]$Endpoint,
    [Parameter(Mandatory)][string]$SigningAccount,
    [Parameter(Mandatory)][string]$CertificateProfile,
    [Parameter(Mandatory)][string]$Dlib,
    [Parameter(Mandatory)][string]$SignTool,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedHash
)
$ErrorActionPreference = 'Stop'
foreach ($tool in @($SignTool,$Dlib)) {
    $sig = Get-AuthenticodeSignature -LiteralPath $tool
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.GetNameInfo('SimpleName',$false) -ne 'Microsoft Corporation') {
        throw "Expected a Microsoft-signed tool at $tool"
    }
}
$source = Join-Path $PSScriptRoot 'FanWatch.exe'
$stage = Join-Path $PSScriptRoot "dist\sign-$([Guid]::NewGuid().ToString('N'))"
New-Item -Path $stage -ItemType Directory | Out-Null
$file = Join-Path $stage 'FanWatch.exe'
Copy-Item -LiteralPath $source -Destination $file
if ((Get-FileHash -LiteralPath $file).Hash -ne $ExpectedHash -or
    (Get-AuthenticodeSignature -LiteralPath $file).Status -ne 'NotSigned') {
    throw 'The executable must match the approved unsigned build.'
}
$metadata = Join-Path $stage 'signing-metadata.json'
@{
    Endpoint = $Endpoint
    CodeSigningAccountName = $SigningAccount
    CertificateProfileName = $CertificateProfile
    ExcludeCredentials = @('EnvironmentCredential','WorkloadIdentityCredential','ManagedIdentityCredential',
        'SharedTokenCacheCredential','VisualStudioCredential','VisualStudioCodeCredential','AzurePowerShellCredential',
        'AzureDeveloperCliCredential','InteractiveBrowserCredential')
} | ConvertTo-Json | Set-Content -LiteralPath $metadata -Encoding ascii
& $SignTool sign /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 /d FanWatch /du https://github.com/Gamedesigner/FanWatch /dlib $Dlib /dmdf $metadata $file
if ($LASTEXITCODE) { throw 'Microsoft Artifact Signing failed.' }
& $SignTool verify /pa /tw /all $file
if ($LASTEXITCODE) { throw 'Signature or timestamp verification failed.' }
& "$PSScriptRoot\Package-Signed.ps1" -SignedFile $file -UnsignedFile $source -OutputDirectory $stage

# Run from the reviewed source checkout after signing a copy of FanWatch.exe.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SignedFile,
    [string]$UnsignedFile = "$PSScriptRoot\FanWatch.exe",
    [string]$OutputDirectory = "$PSScriptRoot\dist\signed"
)
$ErrorActionPreference = 'Stop'
$signature = Get-AuthenticodeSignature -LiteralPath $SignedFile
if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
    !$signature.TimeStamperCertificate -or
    $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -cne 'Ronald Millar') {
    throw 'A valid timestamped Authenticode signature from Ronald Millar is required.'
}
if ((Get-AuthenticodeSignature -LiteralPath $UnsignedFile).Status -ne 'NotSigned') {
    throw 'Provide the original unsigned build for comparison.'
}
# Only the PE checksum, certificate directory and appended certificate may change.
[byte[]]$before = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $UnsignedFile).Path)
[byte[]]$after = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $SignedFile).Path)
$optional = [BitConverter]::ToInt32($before, 60) + 24
if ([BitConverter]::ToUInt16($before, $optional) -ne 0x20b) { throw 'Expected PE32+.' }
$directory = $optional + 112 + 4 * 8
if ([BitConverter]::ToUInt32($after, $directory) -ne $before.Length -or
    [BitConverter]::ToUInt32($after, $directory + 4) + $before.Length -ne $after.Length) {
    throw 'Unexpected certificate location or size.'
}
foreach ($bytes in ($before, $after)) {
    [Array]::Clear($bytes, ($optional + 64), 4)
    [Array]::Clear($bytes, $directory, 8)
}
$sha = [Security.Cryptography.SHA256]::Create()
try {
    if ([Convert]::ToBase64String($sha.ComputeHash($before)) -cne
        [Convert]::ToBase64String($sha.ComputeHash($after, 0, $before.Length))) {
        throw 'Signed program differs from the reviewed build.'
    }
} finally { $sha.Dispose() }
if ([IO.Path]::GetFileName($SignedFile) -cne 'FanWatch.exe') { throw 'Expected FanWatch.exe.' }
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$zip = Join-Path $OutputDirectory FanWatch-win-x64.zip
Compress-Archive -LiteralPath $SignedFile,"$PSScriptRoot\LICENSE","$PSScriptRoot\README.md" -DestinationPath $zip
Get-FileHash -LiteralPath $zip,$SignedFile

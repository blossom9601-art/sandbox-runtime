# Install a verified per-user desktop without replacing the machine-wide client.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Sandbox','Stackliner')][string]$Product,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$Sha256,
    [switch]$NoShortcut
)
$ErrorActionPreference='Stop'
$archive=Join-Path $PSScriptRoot "$Product-x64.zip"
if((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $Sha256){throw 'Unexpected installer checksum'}
$base=Join-Path $env:LOCALAPPDATA "Programs\SandboxWorkspace\SourceBuilds\$Product"
$final=Join-Path $base ($Sha256.Substring(0,16).ToLowerInvariant())
if(Test-Path -LiteralPath $final){throw 'This version already exists. No files changed.'}
$temporary=Join-Path $base ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary -Force|Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::ExtractToDirectory($archive,$temporary)
$hostName="$Product.Windows.exe"
foreach($path in @($hostName,"runtime\node\node.exe","src\console\index.html","bin\$($Product.ToLowerInvariant()).js")){
 if(-not (Test-Path -LiteralPath (Join-Path $temporary $path) -PathType Leaf)){throw 'Incomplete desktop package'}
}
[IO.Directory]::Move($temporary,$final)
if(-not $NoShortcut){
 $menu=[Environment]::GetFolderPath('Programs')
 $link=Join-Path $menu "$Product Community ($($Sha256.Substring(0,8))).lnk"
 if(Test-Path -LiteralPath $link){throw 'Shortcut already exists'}
 $shortcut=(New-Object -ComObject WScript.Shell).CreateShortcut($link)
 $shortcut.WorkingDirectory=$final
 $shortcut.TargetPath=Join-Path $final $hostName
 $shortcut.Save()
}
Write-Output $final

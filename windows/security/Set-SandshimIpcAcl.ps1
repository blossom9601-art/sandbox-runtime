[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LifecycleRoot,

    [Parameter(Mandatory = $true)]
    [string]$IpcRoot,

    [string]$TokenPath,

    [string]$ConfigPath,

    [string]$MetadataPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-FullPath {
    param([Parameter(Mandatory = $true)][string]$Value)

    if (-not [System.IO.Path]::IsPathRooted($Value)) {
        throw 'Sandshim ACL targets must be absolute paths.'
    }
    return [System.IO.Path]::GetFullPath($Value)
}

function Assert-NotReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Value)

    $item = Get-Item -LiteralPath $Value -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Sandshim ACL targets cannot be reparse points.'
    }
}

function New-DirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier]$Owner,
        [Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier[]]$Principals
    )

    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($Owner)
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($principal in $Principals) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $principal,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    return $acl
}

function New-FileAcl {
    param(
        [Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier]$Owner,
        [Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier[]]$Principals
    )

    $acl = [System.Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($Owner)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($principal in $Principals) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $principal,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    return $acl
}

function Assert-SecureAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string[]]$AllowedSid
    )

    $acl = Get-Acl -LiteralPath $Value
    if (-not $acl.AreAccessRulesProtected) {
        throw 'Sandshim ACL inheritance is not disabled.'
    }
    $ownerSid = $acl.Owner | ForEach-Object {
        ([System.Security.Principal.NTAccount]$_).Translate(
            [System.Security.Principal.SecurityIdentifier]
        ).Value
    }
    if ($AllowedSid -notcontains $ownerSid) {
        throw 'Sandshim ACL owner is not an approved principal.'
    }
    $observed = @()
    foreach ($rule in @($acl.Access)) {
        $sid = $rule.IdentityReference.Translate(
            [System.Security.Principal.SecurityIdentifier]
        ).Value
        if (
            $AllowedSid -notcontains $sid -or
            $rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or
            (($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne
                [System.Security.AccessControl.FileSystemRights]::FullControl)
        ) {
            throw 'Sandshim ACL contains an unapproved access rule.'
        }
        $observed += $sid
    }
    foreach ($sid in $AllowedSid) {
        if ($observed -notcontains $sid) {
            throw 'Sandshim ACL is missing an approved principal.'
        }
    }
}

function Set-SecureDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier]$Owner,
        [Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier[]]$Principals,
        [Parameter(Mandatory = $true)][string[]]$AllowedSid
    )

    try {
        Assert-SecureAcl -Value $Value -AllowedSid $AllowedSid
        return
    }
    catch {
        Set-Acl -LiteralPath $Value -AclObject (
            New-DirectoryAcl -Owner $Owner -Principals $Principals
        )
        Assert-SecureAcl -Value $Value -AllowedSid $AllowedSid
    }
}

function Set-SecureFileAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier]$Owner,
        [Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier[]]$Principals,
        [Parameter(Mandatory = $true)][string[]]$AllowedSid
    )

    try {
        Assert-SecureAcl -Value $Value -AllowedSid $AllowedSid
        return
    }
    catch {
        Set-Acl -LiteralPath $Value -AclObject (
            New-FileAcl -Owner $Owner -Principals $Principals
        )
        Assert-SecureAcl -Value $Value -AllowedSid $AllowedSid
    }
}

$resolvedLifecycleRoot = Resolve-FullPath -Value $LifecycleRoot
$resolvedIpcRoot = Resolve-FullPath -Value $IpcRoot
$expectedIpcRoot = Join-Path -Path $resolvedLifecycleRoot -ChildPath 'ipc'
if (-not [System.StringComparer]::OrdinalIgnoreCase.Equals($resolvedIpcRoot, $expectedIpcRoot)) {
    throw 'Sandshim IPC root must be the lifecycle ipc directory.'
}

[void](New-Item -ItemType Directory -Path $resolvedLifecycleRoot -Force)
[void](New-Item -ItemType Directory -Path $resolvedIpcRoot -Force)
Assert-NotReparsePoint -Value $resolvedLifecycleRoot
Assert-NotReparsePoint -Value $resolvedIpcRoot

$currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$administratorsSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$principals = @($currentUserSid, $systemSid, $administratorsSid) |
    Sort-Object -Property Value -Unique
$allowedSid = @($principals | ForEach-Object { $_.Value })

Set-SecureDirectoryAcl -Value $resolvedLifecycleRoot -Owner $currentUserSid `
    -Principals $principals -AllowedSid $allowedSid
Set-SecureDirectoryAcl -Value $resolvedIpcRoot -Owner $currentUserSid `
    -Principals $principals -AllowedSid $allowedSid

$allowedFiles = @('token', 'daemon-config.json', 'daemon.json')
$filePath = @($TokenPath, $ConfigPath, $MetadataPath) | Where-Object {
    -not [string]::IsNullOrWhiteSpace($_)
}
$securedFiles = @()
foreach ($candidate in $FilePath) {
    $resolvedFile = Resolve-FullPath -Value $candidate
    if (
        -not [System.StringComparer]::OrdinalIgnoreCase.Equals(
            [System.IO.Path]::GetDirectoryName($resolvedFile),
            $resolvedIpcRoot
        ) -or
        $allowedFiles -notcontains [System.IO.Path]::GetFileName($resolvedFile)
    ) {
        throw 'Sandshim ACL file target is outside the approved IPC files.'
    }
    if (-not (Test-Path -LiteralPath $resolvedFile -PathType Leaf)) {
        continue
    }
    Assert-NotReparsePoint -Value $resolvedFile
    Set-SecureFileAcl -Value $resolvedFile -Owner $currentUserSid `
        -Principals $principals -AllowedSid $allowedSid
    $securedFiles += [System.IO.Path]::GetFileName($resolvedFile)
}

[pscustomobject]@{
    schema = 'sandbox.native.windows-ipc-acl/v1'
    filesystemDacl = 'enforced'
    namedPipeDacl = 'unverified'
    principals = $allowedSid
    securedFiles = @($securedFiles | Sort-Object -Unique)
} | ConvertTo-Json -Compress -Depth 4

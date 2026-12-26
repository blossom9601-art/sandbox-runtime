[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$operatingSystem = Get-CimInstance Win32_OperatingSystem
$computerSystem = Get-CimInstance Win32_ComputerSystem
$service = Get-CimInstance Win32_Service -Filter "Name='vmcompute'" -ErrorAction SilentlyContinue
$editionId = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID -ErrorAction SilentlyContinue).EditionID
$featureState = 'unknown'

try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName Containers -ErrorAction Stop
    $featureState = [string]$feature.State
} catch {
    # Non-elevated callers cannot always inspect DISM feature state. Unknown is
    # intentionally distinct from disabled so the product cannot claim ready.
    $featureState = 'unknown'
}

$hcsdiag = Get-Command hcsdiag.exe -ErrorAction SilentlyContinue

[ordered]@{
    schema = 'sandbox.native.windows-hcs-host-evidence/v1'
    caption = [string]$operatingSystem.Caption
    editionId = [string]$editionId
    version = [string]$operatingSystem.Version
    buildNumber = [string]$operatingSystem.BuildNumber
    productType = [int]$operatingSystem.ProductType
    containersFeatureState = $featureState
    vmcomputeInstalled = $null -ne $service
    vmcomputeState = if ($service) { [string]$service.State } else { $null }
    hcsdiagAvailable = $null -ne $hcsdiag
    hypervisorPresent = [bool]$computerSystem.HypervisorPresent
    elevated = Test-IsAdministrator
    lifecycleAdapterAvailable = $false
} | ConvertTo-Json -Compress

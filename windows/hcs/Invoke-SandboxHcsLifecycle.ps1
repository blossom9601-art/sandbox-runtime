[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RequestPath,

    [Parameter(Mandatory = $true)]
    [string]$ResponsePath
)

$ErrorActionPreference = 'Stop'
$requestSchema = 'sandbox.native.windows-hcs-request/v1'
$responseSchema = 'sandbox.native.windows-hcs-response/v1'
$maximumDocumentBytes = 1MB
$maximumOutputCharacters = 4MB

function Write-AdapterResponse {
    param([hashtable]$Body)

    $parent = Split-Path -Parent $ResponsePath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        throw 'The HCS response directory does not exist.'
    }
    $payload = [ordered]@{
        schema = $responseSchema
        operation = [string]$request.operation
    }
    foreach ($entry in $Body.GetEnumerator()) {
        $payload[$entry.Key] = $entry.Value
    }
    $json = $payload | ConvertTo-Json -Depth 12 -Compress
    if ($json.Length -gt $maximumDocumentBytes) {
        throw 'The HCS response exceeded its admitted bound.'
    }
    [IO.File]::WriteAllText(
        $ResponsePath,
        $json,
        [Text.UTF8Encoding]::new($false))
}

function Assert-ContainerId {
    param([object]$Value)
    $normalized = [string]$Value
    if ($normalized -notmatch '^[a-z0-9][a-z0-9._-]{0,127}$') {
        throw 'The Windows container ID is invalid.'
    }
    return $normalized
}

function Assert-AbsoluteRegularFile {
    param([object]$Value, [string]$Label)
    $candidate = [string]$Value
    if (-not [IO.Path]::IsPathFullyQualified($candidate)) {
        throw "$Label must be absolute."
    }
    $resolved = [IO.Path]::GetFullPath($candidate)
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        throw "$Label is unavailable."
    }
    $item = Get-Item -LiteralPath $resolved -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Label cannot be a reparse point."
    }
    return $resolved
}

function Invoke-RunHcs {
    param([string[]]$Arguments)

    # PowerShell's call operator receives a fixed executable and an argument
    # array. No user value is evaluated as PowerShell source or a command line.
    $lines = @(& $runhcsExecutable @Arguments 2>&1)
    $exitCode = $LASTEXITCODE
    $text = ($lines | ForEach-Object { [string]$_ }) -join [Environment]::NewLine
    if ($text.Length -gt $maximumOutputCharacters) {
        throw 'runhcs output exceeded its admitted bound.'
    }
    return [ordered]@{
        exitCode = [int]$exitCode
        output = $text
    }
}

try {
    $resolvedRequest = Assert-AbsoluteRegularFile $RequestPath 'RequestPath'
    $requestItem = Get-Item -LiteralPath $resolvedRequest
    if ($requestItem.Length -lt 2 -or $requestItem.Length -gt $maximumDocumentBytes) {
        throw 'The HCS request is outside its admitted bounds.'
    }
    if (-not [IO.Path]::IsPathFullyQualified($ResponsePath)) {
        throw 'ResponsePath must be absolute.'
    }
    $ResponsePath = [IO.Path]::GetFullPath($ResponsePath)
    if (Test-Path -LiteralPath $ResponsePath) {
        throw 'ResponsePath already exists.'
    }
    if ((Split-Path -Parent $resolvedRequest) -ne (Split-Path -Parent $ResponsePath)) {
        throw 'RequestPath and ResponsePath must share a managed directory.'
    }

    $request = Get-Content -LiteralPath $resolvedRequest -Raw | ConvertFrom-Json
    if ([string]$request.schema -ne $requestSchema) {
        throw 'The HCS request schema is invalid.'
    }
    $operation = [string]$request.operation
    if ($operation -notin @('probe', 'create', 'start', 'inspect', 'exec', 'stop', 'remove', 'list')) {
        throw 'The HCS operation is unsupported.'
    }
    $runhcsExecutable = Assert-AbsoluteRegularFile $request.runhcsExecutable 'runhcs executable'
    $stateRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Sandbox\hcs\state'
    New-Item -ItemType Directory -Path $stateRoot -Force | Out-Null
    $baseArguments = @('--root', $stateRoot)

    if ($operation -eq 'probe') {
        $result = Invoke-RunHcs @('--version')
        Write-AdapterResponse @{
            ok = $result.exitCode -eq 0
            ready = $result.exitCode -eq 0
            exitCode = $result.exitCode
        }
        exit $(if ($result.exitCode -eq 0) { 0 } else { 3 })
    }

    $id = if ($operation -eq 'list') { $null } else { Assert-ContainerId $request.id }
    $arguments = @($baseArguments)
    switch ($operation) {
        'create' {
            $bundlePath = [string]$request.bundlePath
            if (-not [IO.Path]::IsPathFullyQualified($bundlePath) -or
                -not (Test-Path -LiteralPath $bundlePath -PathType Container)) {
                throw 'The OCI bundle path is invalid.'
            }
            $arguments += @('create', '--bundle', [IO.Path]::GetFullPath($bundlePath), $id)
        }
        'start' { $arguments += @('start', $id) }
        'inspect' { $arguments += @('state', $id) }
        'exec' {
            $processSpec = Assert-AbsoluteRegularFile $request.processSpecPath 'exec process document'
            $arguments += @('exec', '--process', $processSpec, $id)
        }
        'stop' {
            $signal = if ([bool]$request.force) { 'SIGKILL' } else { 'SIGTERM' }
            $arguments += @('kill', $id, $signal)
        }
        'remove' {
            $arguments += @('delete')
            if ([bool]$request.force) { $arguments += '--force' }
            $arguments += $id
        }
        'list' { $arguments += 'list' }
    }

    $result = Invoke-RunHcs $arguments
    if ($result.exitCode -ne 0) {
        Write-AdapterResponse @{
            ok = $false
            code = 'WINDOWS_HCS_COMMAND_FAILED'
            exitCode = $result.exitCode
        }
        exit 3
    }

    $body = @{
        ok = $true
        exitCode = 0
    }
    switch ($operation) {
        'create' { $body.status = 'created' }
        'start' { $body.status = 'running' }
        'stop' { $body.status = 'stopped' }
        'remove' { $body.deleted = $true }
        'exec' {
            $body.stdout = $result.output
            $body.stderr = ''
        }
        'inspect' {
            $state = $result.output | ConvertFrom-Json
            $body.state = [ordered]@{
                id = [string]$state.id
                status = ([string]$state.status).ToLowerInvariant()
                pid = if ($state.pid) { [int]$state.pid } else { $null }
                bundle = if ($state.bundle) { [string]$state.bundle } else { $null }
            }
        }
        'list' {
            $containers = $result.output | ConvertFrom-Json
            $body.containers = @($containers)
        }
    }
    Write-AdapterResponse $body
    exit 0
}
catch {
    try {
        if ($null -ne $request -and -not (Test-Path -LiteralPath $ResponsePath)) {
            Write-AdapterResponse @{
                ok = $false
                code = 'WINDOWS_HCS_ADAPTER_REJECTED'
                exitCode = $null
            }
        }
    } catch {}
    Write-Error 'The Sandbox HCS lifecycle adapter rejected the request.'
    exit 3
}

#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$Dol,
    [Parameter(Mandatory)] [string]$GhidraHome,
    [Parameter(Mandatory)] [string]$OutputDirectory,
    [string]$JavaHome,
    [switch]$ImportOnly
)

$ErrorActionPreference = 'Stop'
$inputFile = Get-Item -LiteralPath $Dol
if ($inputFile.PSIsContainer -or $inputFile.Extension -ne '.dol') {
    throw "Expected an existing .dol file: $Dol"
}

$ghidraDirectory = (Resolve-Path -LiteralPath $GhidraHome).ProviderPath
$headless = Join-Path $ghidraDirectory 'support/analyzeHeadless.bat'
if (-not (Test-Path -LiteralPath $headless -PathType Leaf)) {
    throw "Ghidra headless launcher not found: $headless"
}
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$staging = Join-Path ([IO.Path]::GetTempPath()) ('ghidra-dol-' + [Guid]::NewGuid().ToString('N'))
# Windows batch launchers interpret cmd metacharacters even when invoked from PowerShell.
foreach ($batchPath in @($ghidraDirectory, $destination, $staging, $JavaHome)) {
    if ($batchPath -match '[%!&^|<>\r\n"]') {
        throw "Unsupported character in a path passed to the Ghidra batch launcher: $batchPath"
    }
}
if ($JavaHome -and -not (Test-Path -LiteralPath (Join-Path $JavaHome 'bin/java.exe') -PathType Leaf)) {
    throw "Java executable not found in $JavaHome"
}

$inputHash = (Get-FileHash -LiteralPath $inputFile.FullName -Algorithm SHA256).Hash
$null = New-Item -Path $destination -ItemType Directory
$null = New-Item -Path $staging -ItemType Directory
$copy = Join-Path $staging 'input.dol'
$map = Join-Path $staging 'input.map'
$log = Join-Path $destination 'import.log'
$previousJavaHome = $env:JAVA_HOME
$previousJavaOptions = $env:JAVA_TOOL_OPTIONS

try {
    Copy-Item -LiteralPath $inputFile.FullName -Destination $copy
    if ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -ne $inputHash) {
        throw 'The staged DOL does not match the input SHA-256'
    }
    # An empty associated map suppresses GameCubeLoader's modal prompt without adding symbols.
    [IO.File]::Create($map).Dispose()
    if ($JavaHome) {
        $env:JAVA_HOME = $JavaHome
    }
    $env:JAVA_TOOL_OPTIONS = '-Djava.awt.headless=true'

    $arguments = @($destination, 'study', '-import', $copy, '-loader', 'GameCubeLoader',
                   '-max-cpu', '4', '-log', $log)
    if ($ImportOnly) {
        $arguments += '-noanalysis'
    } else {
        $arguments += @('-analysisTimeoutPerFile', '180')
    }
    & $headless @arguments 2>&1 |
        Select-String 'Using Loader|Using Language|REPORT: Analysis|REPORT: Save|REPORT: Import|ERROR|Exception'
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $log) -or
        -not (Select-String -LiteralPath $log -SimpleMatch 'REPORT: Import succeeded' -Quiet)) {
        throw "DOL import failed. See $log"
    }
    if (-not $ImportOnly -and
        -not (Select-String -LiteralPath $log -SimpleMatch 'REPORT: Analysis succeeded' -Quiet)) {
        throw "DOL imported, but analysis did not complete. See $log"
    }
    "Input SHA-256: $inputHash"
    "Project: $(Join-Path $destination 'study.gpr')"
} finally {
    $env:JAVA_HOME = $previousJavaHome
    $env:JAVA_TOOL_OPTIONS = $previousJavaOptions
    foreach ($temporaryFile in @($copy, $map)) {
        if (Test-Path -LiteralPath $temporaryFile) {
            [IO.File]::Delete($temporaryFile)
        }
    }
    [IO.Directory]::Delete($staging)
}

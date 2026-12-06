param(
    [string]$Toolchain = (Join-Path $env:LOCALAPPDATA 'SIEM-Project-GPT\toolchain'),
    [int]$Port = 8765,
    [switch]$BuildOnly
)

$ErrorActionPreference = 'Stop'
$compilerBin = Join-Path $Toolchain 'msys64\ucrt64\bin'
$compiler = Join-Path $compilerBin 'g++.exe'
$npcapSdk = Join-Path $Toolchain 'npcap-sdk-1.17'
$npcapLib = Join-Path $npcapSdk 'Lib\x64\wpcap.lib'
$npcapRuntime = Join-Path $env:SystemRoot 'System32\Npcap'
if (!(Test-Path -LiteralPath $compiler) -or !(Test-Path -LiteralPath $npcapLib)) {
    throw "MSYS2 UCRT64 ou SDK do Npcap não encontrado em $Toolchain. Consulte o README."
}
if (!(Test-Path -LiteralPath (Join-Path $npcapRuntime 'wpcap.dll'))) {
    throw 'O driver Npcap não está instalado. Consulte o README.'
}
$env:Path = "$compilerBin;$npcapRuntime;$env:Path"
$build = Join-Path $PSScriptRoot 'build'
$null = New-Item -ItemType Directory -Path $build -Force
$exe = Join-Path $build 'capture_packets.exe'
Push-Location -LiteralPath $PSScriptRoot
try {
    $compileArgs = @(
        '-std=c++11', '-Wall', '-Wextra', '-O2', '-I', (Join-Path $npcapSdk 'Include'),
        'src/sniffer/src/main.cpp', 'src/sniffer/src/capturingPackets.cpp',
        $npcapLib, '-lws2_32', '-o', $exe
    )
    & $compiler @compileArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if (!$BuildOnly) {
        & python -m src.collector --sniffer $exe --port $Port --open
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}

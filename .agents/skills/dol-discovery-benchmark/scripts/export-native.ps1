param(
    [Parameter(Mandatory)][string]$Repository,
    [Parameter(Mandatory)][string]$Dol,
    [Parameter(Mandatory)][string]$Output,
    [switch]$Legacy
)

$ErrorActionPreference = 'Stop'
$repoPath = (Resolve-Path -LiteralPath $Repository).Path
$dolPath = (Resolve-Path -LiteralPath $Dol).Path
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
$cratePath = Join-Path $repoPath 'gcrecomp-core'
if (-not (Test-Path -LiteralPath (Join-Path $cratePath 'Cargo.toml') -PathType Leaf)) {
    throw "Core crate not found: $cratePath"
}
if (Test-Path -LiteralPath $outputPath) { throw "Output already exists: $outputPath" }

$scratch = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ("dol-export-" + [guid]::NewGuid().ToString('N')))
$manifest = Join-Path $scratch.FullName 'Cargo.toml'
$source = Join-Path $scratch.FullName 'main.rs'
$tomlPath = $cratePath.Replace('\', '/').Replace('"', '\"')
@"
[package]
name = "dol-function-export"
version = "0.1.0"
edition = "2021"

[dependencies]
gcrecomp-core = { path = "$tomlPath" }

[[bin]]
name = "dol-function-export"
path = "main.rs"
"@ | Set-Content -LiteralPath $manifest -Encoding utf8NoBOM
if ($Legacy) {
    $formatRanges = 'String::new()'
} else {
    $formatRanges = 'f.body_ranges.iter().map(|r| format!("{:08x}-{:08x}", r.start, r.end)).collect::<Vec<_>>().join(";")'
}
@"
use gcrecomp_core::recompiler::{parser::DolFile, pipeline::RecompilationPipeline};
use std::io::{BufWriter, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    let dol = DolFile::parse(&std::fs::read(&args[1])?, &args[1].to_string_lossy())?;
    let (functions, _) = RecompilationPipeline::analyze(&dol)?;
    let mut out = BufWriter::new(std::fs::File::create_new(&args[2])?);
    writeln!(out, "entry\tname\tspan_bytes\tdecoded_words\tbody_ranges")?;
    for f in &functions {
        let ranges = $formatRanges;
        writeln!(out, "{:08x}\t{}\t{}\t{}\t{}", f.address, f.name, f.byte_size, f.instruction_count, ranges)?;
    }
    out.flush()?;
    println!("Exported {} functions", functions.len());
    Ok(())
}
"@ | Set-Content -LiteralPath $source -Encoding utf8NoBOM

$lockfile = Join-Path $repoPath 'Cargo.lock'
if (Test-Path -LiteralPath $lockfile -PathType Leaf) {
    Copy-Item -LiteralPath $lockfile -Destination (Join-Path $scratch.FullName 'Cargo.lock')
}
& cargo.exe run --quiet --release --manifest-path $manifest -- $dolPath $outputPath
if ($LASTEXITCODE -ne 0) { throw "Native inventory export failed. Probe: $($scratch.FullName)" }
Write-Output "Inventory: $outputPath"

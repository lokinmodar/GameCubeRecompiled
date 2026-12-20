param(
    [Parameter(Mandatory)][string]$Repository,
    [Parameter(Mandatory)][string]$Out,
    [Parameter(Mandatory)][string]$Ghidra
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath $Repository).Path
$outPath = (New-Item -ItemType Directory -Path $Out).FullName
$core = (Join-Path $repo 'gcrecomp-core').Replace('\', '/')
$env:GHIDRA_INSTALL_DIR = (Resolve-Path -LiteralPath $Ghidra).Path
$env:RUST_LOG = 'info'
$env:CARGO_TARGET_DIR = Join-Path $repo 'target'
@'
import struct, sys
from pathlib import Path
root = Path(sys.argv[1])
image = bytearray(256)
for offset, value in [(0, 256), (0x48, 0x80004000), (0x90, 20), (0xe0, 0x8000400c)]:
    struct.pack_into(">I", image, offset, value)
image.extend(struct.pack(">5I", 0x38630007, 0x4e800020, 0x3860007b, 0x3860002a, 0x4bfffff0))
(root / "split.dol").write_bytes(image)
(root / "split.map").write_text("")
'@ | python.exe -X utf8 - $outPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$log = Join-Path $outPath 'recompile.log'
& cargo.exe run --quiet --offline --locked -p gcrecomp-cli --manifest-path (Join-Path $repo 'Cargo.toml') -- recompile --dol-file (Join-Path $outPath 'split.dol') --output-dir $outPath *> $log
if ($LASTEXITCODE -ne 0 -or
    (Select-String -LiteralPath $log -Quiet -Pattern 'falling back to native') -or
    -not (Select-String -LiteralPath $log -Quiet -Pattern '2 successful, 0 failed out of 2 total functions')) {
    throw "Expected Ghidra to emit two functions without fallback. See $log"
}

@"
[package]
name = "prove-ghidra-headless"
version = "0.1.0"
edition = "2021"
[dependencies]
gcrecomp-core = { path = "$core" }
anyhow = "1"
[[bin]]
name = "execute"
path = "execute.rs"
"@ | Set-Content -LiteralPath (Join-Path $outPath 'Cargo.toml') -Encoding utf8NoBOM
@'
#[path = "recompiled.rs"]
mod generated;
use gcrecomp_core::runtime::{context::CpuContext, memory::MemoryManager};

fn main() -> anyhow::Result<()> {
    let mut cpu = CpuContext::new();
    cpu.lr = 0x80008000;
    let mut memory = MemoryManager::new();
    assert_eq!(generated::call_function_by_address(generated::ENTRY_POINT, &mut cpu, &mut memory)?, Some(49));
    assert_eq!(cpu.lr, 0x80008000);
    println!("CLI used Ghidra, returned 49 across its split functions and preserved LR.");
    Ok(())
}
'@ | Set-Content -LiteralPath (Join-Path $outPath 'execute.rs') -Encoding utf8NoBOM
& cargo.exe run --quiet --offline --manifest-path (Join-Path $outPath 'Cargo.toml')
exit $LASTEXITCODE

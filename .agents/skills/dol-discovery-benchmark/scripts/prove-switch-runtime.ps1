param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $Out | Out-Null
$repo = (Resolve-Path -LiteralPath $Repository).Path
$outPath = (Resolve-Path -LiteralPath $Out).Path
$core = (Join-Path $repo 'gcrecomp-core').Replace('\', '/')
$env:GHIDRA_INSTALL_DIR = $null
$env:CARGO_TARGET_DIR = Join-Path $repo 'target'
@'
from pathlib import Path
from struct import pack_into, pack
import sys

def emit(path, functions, data):
    image = bytearray(256)
    for idx, address, words in [*functions, *data]:
        for field, value in [(0, len(image)), (0x48, address), (0x90, 4 * len(words))]:
            pack_into(">I", image, field + 4 * idx, value)
        image.extend(pack(">" + "I" * len(words), *words))
    pack_into(">I", image, 0xe0, functions[0][1])
    path.write_bytes(image)

root = Path(sys.argv[1])
switch = [0x28030001, 0x4181001c, 0x3c808000, 0x5465103a, 0x38844800,
          0x7cc4282e, 0x7cc903a6, 0x4e800420, 0x48000014,
          0x3860000a, 0x4e800020, 0x38600014, 0x4e800020, 0x3860001e,
          0x48000004, 0x4e800020]
first_case, second_case = 0x80004024, 0x8000402c
fallback = [0x38600028, 0x4e800020]
helper = [0x48000011, 0x4e800020, 0, 0, *fallback]
emit(root/'switch.dol', [(0,0x80004000,switch),(1,0x80005000,helper)],
     [(7,0x80004800,[first_case,second_case])])

# A conditional LR return guards a table whose base is set in a predecessor.
conditional = [0x39e04800, 0x65ee8000, 0x48000008, 0,  # li r15, 0x4800; oris r14,r15,0x8000
               0x28030001, 0x4d810020, 0x5465103a, 0x7cce282e, 0x7cc903a6,
               0x4e800420, 0x3860000a, 0x4e800020, 0x38600014, 0x4e800020]
emit(root/'conditional.dol', [(0,0x80004000,conditional)],
     [(7,0x80004800,[0x80004028,0x80004030])])

caller = [0x3cc08001, 0x38c6a001, 0x7cc803a6, 0x4e800021, 0x4e800020]
callee = [0, 0x4e800020, 0x38600025, 0x4e800020]
emit(root/'call.dol', [(0,0x80004000,caller),(1,0x80009ff8,callee)],[])
'@ | python.exe -X utf8 - $outPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
foreach ($case in @('switch', 'call', 'conditional')) {
    & cargo.exe run --locked --quiet -p gcrecomp-cli --manifest-path (Join-Path $repo 'Cargo.toml') -- recompile --dol-file (Join-Path $outPath "$case.dol") --output-dir (Join-Path $outPath $case)
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
@"
[package]
name = "prove-generated-dol"
version = "0.1.0"
edition = "2021"

[dependencies]
gcrecomp-core = { path = "$core" }
anyhow = "1"

[[bin]]
name = "prove-generated-dol"
path = "main.rs"
"@ | Set-Content -LiteralPath (Join-Path $outPath 'Cargo.toml') -Encoding utf8NoBOM
@'
#[path = "switch/recompiled.rs"]
mod switch;
#[path = "call/recompiled.rs"]
mod call;
#[path = "conditional/recompiled.rs"]
mod conditional;
use gcrecomp_core::runtime::{context::CpuContext, memory::MemoryManager};

fn main() -> anyhow::Result<()> {
    let mut memory = MemoryManager::new();
    switch::load_image(&mut memory);
    for (index, expected) in [(0, 10), (1, 20), (2, 30), (u32::MAX, 30)] {
        let mut cpu = CpuContext::new();
        cpu.set_register(0, 0x789);
        cpu.set_register(3, index);
        assert_eq!(switch::call_function_by_address(switch::ENTRY_POINT, &mut cpu, &mut memory)?, Some(expected));
    }
    memory.write_u32(0x80004800, 0x80005011)?;
    let mut cpu = CpuContext::new();
    assert_eq!(switch::call_function_by_address(switch::ENTRY_POINT, &mut cpu, &mut memory)?, Some(40));
    call::load_image(&mut memory);
    let mut cpu = CpuContext::new();
    cpu.set_register(0, 0x789);
    assert_eq!(call::call_function_by_address(call::ENTRY_POINT, &mut cpu, &mut memory)?, Some(37));
    conditional::load_image(&mut memory);
    for (index, expected) in [(0, 10), (1, 20), (2, 2), (u32::MAX, u32::MAX)] {
        let mut cpu = CpuContext::new();
        cpu.set_register(3, index);
        assert_eq!(conditional::call_function_by_address(conditional::ENTRY_POINT, &mut cpu, &mut memory)?, Some(expected));
    }
    println!("Verified generated Rust: switch cases, defaults, changed table, constant LR call and inherited table base.");
    Ok(())
}
'@ | Set-Content -LiteralPath (Join-Path $outPath 'main.rs') -Encoding utf8NoBOM
& cargo.exe run --quiet --manifest-path (Join-Path $outPath 'Cargo.toml')
exit $LASTEXITCODE

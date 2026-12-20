param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath $Repository).Path
$outPath = (New-Item -ItemType Directory -Path $Out).FullName
$core = (Join-Path $repo 'gcrecomp-core').Replace('\', '/')
$env:CARGO_TARGET_DIR = Join-Path $repo 'target'

@"
[package]
name = "prove-ghidra-ranges"
version = "0.1.0"
edition = "2021"
[dependencies]
gcrecomp-core = { path = "$core" }
anyhow = "1"
serde_json = "1"
[[bin]]
name = "generate"
path = "generate.rs"
[[bin]]
name = "execute"
path = "execute.rs"
"@ | Set-Content -LiteralPath (Join-Path $outPath 'Cargo.toml') -Encoding utf8NoBOM

@'
use gcrecomp_core::recompiler::{
    decoder::Instruction,
    ghidra::GhidraAnalysis,
    pipeline::{PipelineContext, RecompilationPipeline},
};

fn main() -> anyhow::Result<()> {
    let start = 0x8000_4000;
    let entry = start + 12;
    let metadata = serde_json::json!({
        "address": entry, "name": "sub_8000400c", "size": 16,
        "body_ranges": [{"start": start, "end": start + 8}, {"start": entry, "end": entry + 8}],
        "calling_convention": "default", "parameters": [],
        "local_variables": [], "basic_blocks": []
    });
    let words = [0x3863_0007, 0x4e80_0020, 0x3860_007b, 0x3860_002a, 0x4bff_fff0];
    let instructions = words.into_iter().enumerate()
        .map(|(i, word)| Instruction::decode(word, start + 4 * i as u32))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut pipeline = PipelineContext {
        ghidra_analysis: Some(GhidraAnalysis {
            functions: vec![serde_json::from_value(metadata)?],
            symbols: vec![], instructions: Default::default(), decompiled_code: Default::default(),
        }),
        instructions: Some(instructions),
        ..Default::default()
    };
    RecompilationPipeline::stage_generate_code(&mut pipeline)?;
    let code = pipeline.rust_code.unwrap();
    assert!(!code.contains("ctx.set_register(3, 123u32)"));
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/generated.rs"), code)?;
    Ok(())
}
'@ | Set-Content -LiteralPath (Join-Path $outPath 'generate.rs') -Encoding utf8NoBOM

@'
#[allow(dead_code, unused_variables)]
mod generated;
use gcrecomp_core::runtime::{context::CpuContext, memory::MemoryManager};

fn main() -> anyhow::Result<()> {
    let mut cpu = CpuContext::new();
    let mut memory = MemoryManager::new();
    assert_eq!(generated::call_function_by_address(0x8000400c, &mut cpu, &mut memory)?, Some(49));
    println!("Generated Rust entered at 0x8000400c and returned 49 via the earlier block.");
    Ok(())
}
'@ | Set-Content -LiteralPath (Join-Path $outPath 'execute.rs') -Encoding utf8NoBOM

$manifest = Join-Path $outPath 'Cargo.toml'
$lockfile = Join-Path $repo 'Cargo.lock'
if (Test-Path -LiteralPath $lockfile -PathType Leaf) {
    Copy-Item -LiteralPath $lockfile -Destination (Join-Path $outPath 'Cargo.lock')
}
& cargo.exe run --quiet --offline --manifest-path $manifest --bin generate
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& cargo.exe run --quiet --offline --manifest-path $manifest --bin execute
exit $LASTEXITCODE

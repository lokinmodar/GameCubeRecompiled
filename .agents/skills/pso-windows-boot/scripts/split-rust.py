"""Build private compilation units for a generated GCRecomp Rust module."""
import argparse
import re
import shutil
from pathlib import Path

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("workspace", type=Path)
p.add_argument("source", type=Path)
p.add_argument("--chunk-bytes", type=int, default=4_000_000)
args = p.parse_args()
root = args.workspace
main = root / "recompiled"
source = args.source.read_text(encoding="utf-8")
matches = list(re.finditer(r"^pub fn ([A-Za-z_][A-Za-z0-9_]*)\(", source, re.M))
dispatcher = next(i for i,m in enumerate(matches) if m[1] == "call_function_by_address")
prefix = source[:matches[0].start()]
body_start = source.rfind("\n/// Function dispatcher -", 0, matches[dispatcher].start())
if body_start == -1:
    body_start = matches[dispatcher].start()
body = source[body_start:]
module_parent = main / "shards"
module_parent.mkdir()
bridge = module_parent / "bridge"
bridge.mkdir()
(bridge / "Cargo.toml").write_text('''[package]
name = "recompiled-bridge"
version = "0.1.0"
edition = "2021"
[lib]
path = "lib.rs"
[dependencies]
gcrecomp-core = { path = "../../../gcrecomp-core" }
anyhow = "1"
''', encoding="utf-8")
(bridge / "lib.rs").write_text('''use std::sync::OnceLock;
use gcrecomp_core::runtime::{context::CpuContext, memory::MemoryManager};
type Dispatch = fn(u32, &mut CpuContext, &mut MemoryManager) -> anyhow::Result<Option<u32>>;
pub static DISPATCH: OnceLock<Dispatch> = OnceLock::new();
pub fn call_function_by_address(address: u32, ctx: &mut CpuContext, memory: &mut MemoryManager)
    -> anyhow::Result<Option<u32>> {
    DISPATCH.get().expect("recompiled dispatcher not initialized")(address, ctx, memory)
}
''', encoding="utf-8")
chunks, current, size = [], [], 0
for i in range(dispatcher):
    end = body_start if i + 1 == dispatcher else matches[i+1].start()
    function = source[matches[i].start():end]
    if current and size + len(function) > args.chunk_bytes:
        chunks.append(current)
        current, size = [], 0
    current.append((matches[i][1], function))
    size += len(function)
if current:
    chunks.append(current)
manifest = (main / "Cargo.toml").read_text(encoding="utf-8")
manifest = manifest.split("# compilation shards")[0] + '\n# compilation shards\n'
manifest += 'recompiled-bridge = { path = "shards/bridge" }\n'
profiles = []
modules = {}
for i, chunk in enumerate(chunks):
    name = f"game_shard_{i:02}"
    folder = module_parent / name
    folder.mkdir()
    (folder / "Cargo.toml").write_text(f'''[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
[lib]
path = "lib.rs"
[dependencies]
gcrecomp-core = {{ path = "../../../gcrecomp-core" }}
recompiled-bridge = {{ path = "../bridge" }}
anyhow = "1"
''', encoding="utf-8")
    imports = prefix[:prefix.index("/// Original DOL entry")]
    (folder / "lib.rs").write_text(
        imports + "use recompiled_bridge::call_function_by_address;\n\n" +
        "".join(code for _, code in chunk), encoding="utf-8"
    )
    modules.update((symbol, name) for symbol, _ in chunk)
    manifest += f'{name} = {{ path = "shards/{name}" }}\n'
    profiles.append(f'[profile.dev.package.{name}]\ndebug = false\nincremental = false\n')
body, replaced = re.subn(r"(=> )([A-Za-z_][A-Za-z0-9_]*)(\(ctx, memory\),)", lambda m: (
    m[1] + modules[m[2]] + "::" + m[2] + m[3] if m[2] in modules else m[0]
), body)
assert replaced == dispatcher, (replaced, dispatcher)
body = body.replace("    // Static function address mapping", "    let _ = recompiled_bridge::DISPATCH.set(call_function_by_address);")
(main / "Cargo.toml").write_text(manifest, encoding="utf-8")
workspace = root / "Cargo.toml"
workspace.write_text(workspace.read_text(encoding="utf-8") + "\n" + "\n".join(profiles), encoding="utf-8")
(main / "src" / "lib.rs").write_text(prefix + body, encoding="utf-8")
shutil.copyfile(args.source.with_name("game_image.bin"), main / "src" / "game_image.bin")
print(f"Split {dispatcher} functions across {len(chunks)} crates.")

// Rust code generator with optimizations
pub mod memory;
pub mod register;

use crate::recompiler::analysis::FunctionMetadata;
use crate::recompiler::decoder::{DecodedInstruction, InstructionType, Operand};
use crate::recompiler::discovery::LocalJumps;
use anyhow::Result;
use std::collections::{BTreeSet, HashMap};

pub struct CodeGenerator {
    indent_level: usize,
    _register_map: HashMap<u8, String>,
    _next_temp: usize,
    register_values: HashMap<u8, RegisterValue>,
    optimize: bool,
    function_calls: Vec<u32>,              // Track function call targets
    _basic_block_map: HashMap<u32, usize>, // Map addresses to basic block indices
}

#[derive(Debug, Clone)]
enum RegisterValue {
    Constant(u32),
    _Variable(String),
    Unknown,
}

impl CodeGenerator {
    pub fn new() -> Self {
        Self {
            indent_level: 0,
            _register_map: HashMap::new(),
            _next_temp: 0,
            register_values: HashMap::new(),
            optimize: true,
            function_calls: Vec::new(),
            _basic_block_map: HashMap::new(),
        }
    }

    pub fn with_optimizations(mut self, optimize: bool) -> Self {
        self.optimize = optimize;
        self
    }

    pub fn generate_function(
        &mut self,
        metadata: &FunctionMetadata,
        instructions: &[DecodedInstruction],
    ) -> Result<String> {
        self.generate_function_with_jumps(metadata, instructions, None)
    }

    pub(super) fn generate_function_with_jumps(
        &mut self,
        metadata: &FunctionMetadata,
        instructions: &[DecodedInstruction],
        local_jumps: Option<&LocalJumps>,
    ) -> Result<String> {
        let mut code = String::new();

        // Generate function signature
        code.push_str(&self.generate_function_signature(metadata)?);
        code.push_str(" {\n");

        self.indent_level += 1;

        // Generate function body
        code.push_str(&self.generate_function_body(metadata.address, instructions, local_jumps)?);

        self.indent_level -= 1;
        code.push_str("}\n");

        Ok(code)
    }

    fn generate_function_signature(&self, metadata: &FunctionMetadata) -> Result<String> {
        let mut sig = String::new();

        // Function name - include address for uniqueness and dispatcher matching
        let func_name = if metadata.name.is_empty() || metadata.name.starts_with("sub_") {
            format!("func_0x{:08X}", metadata.address)
        } else {
            format!(
                "{}_{:08X}",
                self.sanitize_identifier(&metadata.name),
                metadata.address
            )
        };

        sig.push_str("pub fn ");
        sig.push_str(&func_name);
        sig.push('(');

        // Standard function signature: ctx and memory (PowerPC calling convention)
        sig.push_str("ctx: &mut CpuContext, memory: &mut MemoryManager");

        // Note: Parameters are passed via registers (r3-r10) in PowerPC calling convention
        // They're already in ctx when the function is called, so we don't need explicit parameters

        sig.push_str(") -> Result<Option<u32>>");

        Ok(sig)
    }

    /// Generate a function body as a basic-block state machine:
    /// Start at the entry block and dispatch subsequent blocks by index.
    /// Branches set `__blk` to the target block (intra-function) so loops and
    /// conditionals actually execute, instead of returning at the first branch.
    /// An iteration guard bounds runaway loops so a recompiled spin-wait can't hang
    /// the host. We intentionally skip dead-code elimination here — it would drop
    /// instructions and break the address→block mapping.
    fn generate_function_body(
        &mut self,
        entry: u32,
        instructions: &[DecodedInstruction],
        local_jumps: Option<&LocalJumps>,
    ) -> Result<String> {
        if instructions.is_empty() {
            return Ok(format!("{}Ok(Some(ctx.get_register(3)))\n", self.indent()));
        }

        let has_instruction = |address| {
            instructions
                .binary_search_by_key(&address, |inst| inst.address)
                .is_ok()
        };
        anyhow::ensure!(
            has_instruction(entry),
            "Function entry {entry:#010x} has no decoded instruction"
        );

        // 1. Leaders: function entry, branch targets (intra), and post-branch addresses.
        let mut leaders: BTreeSet<u32> = BTreeSet::new();
        leaders.insert(instructions[0].address);
        leaders.insert(entry);
        if let Some(jumps) = local_jumps {
            leaders.extend(
                jumps
                    .values()
                    .flatten()
                    .copied()
                    .filter(|&t| has_instruction(t)),
            );
        }
        for pair in instructions.windows(2) {
            if pair[0].address.wrapping_add(4) != pair[1].address {
                leaders.insert(pair[1].address);
            }
        }
        for inst in instructions {
            if !matches!(inst.instruction.instruction_type, InstructionType::Branch) {
                continue;
            }
            let after = inst.address.wrapping_add(4);
            if has_instruction(after) {
                leaders.insert(after);
            }
            if let Some(t) = Self::branch_target(inst) {
                if has_instruction(t) {
                    leaders.insert(t);
                }
            }
        }
        let leader_vec: Vec<u32> = leaders.iter().copied().collect();
        let block_of: HashMap<u32, usize> = leader_vec
            .iter()
            .enumerate()
            .map(|(i, &a)| (a, i))
            .collect();
        let n = leader_vec.len();

        // 2. Partition instructions into blocks (largest leader <= address).
        let mut blocks: Vec<Vec<&DecodedInstruction>> = vec![Vec::new(); n];
        for inst in instructions {
            let bi = leader_vec
                .partition_point(|&l| l <= inst.address)
                .saturating_sub(1);
            blocks[bi].push(inst);
        }

        // 3. Emit the state machine.
        let ind = self.indent();
        let mut code = String::new();
        // Watchdog check, once per call: bounds total recompiled work so a call
        // into recompiled code always returns (it may spin on unemulated hw).
        code.push_str(&format!(
            "{ind}if gcrecomp_core::runtime::out_of_budget() {{ anyhow::bail!(\"Guest watchdog expired at entry 0x{entry:08X}, LR={{:#010x}}\", ctx.lr); }}\n"
        ));
        code.push_str(&format!(
            "{ind}gcrecomp_core::runtime::trace_call(0x{entry:08X}u32);\n"
        ));
        code.push_str(&format!("{ind}let mut __steps: u64 = 0;\n"));
        // Loop guard: per-function hard cap, plus a cheap watchdog poll every 64K
        // iterations so a spinning loop bails promptly once the deadline passes.
        let addresses = leader_vec
            .iter()
            .map(|address| format!("0x{address:08X}u32"))
            .collect::<Vec<_>>()
            .join(", ");
        code.push_str(&format!(
            "{ind}const BLOCKS: &[u32] = &[{addresses}];\n{ind}let mut __blk = ctx.take_resume_block(BLOCKS, 0x{entry:08X});\n{ind}loop {{\n"
        ));
        code.push_str(&format!(
            "{ind}__steps += 1; if __steps > 8_000_000 || (__steps & 0xFFFF == 0 && gcrecomp_core::runtime::out_of_budget()) {{ let pc = BLOCKS[__blk as usize]; anyhow::bail!(\"Guest execution limit exceeded in 0x{entry:08X} at {{pc:#010x}} after {{__steps}} blocks, LR={{:#010x}}\", ctx.lr); }}\n{ind}if __steps & 0xFF == 0 {{ let stack = ctx.get_register(1); if let Err(error) = gcrecomp_core::runtime::poll_guest_interrupt(0x{entry:08X}, BLOCKS[__blk as usize], ctx, memory, call_function_by_address) {{ __blk = gcrecomp_core::runtime::resume_guest_block(error, BLOCKS, stack, ctx.get_register(1))?; continue; }} }}\n"
        ));
        code.push_str(&format!("{ind}match __blk {{\n"));

        for (bi, block) in blocks.iter().enumerate() {
            // Each block may have multiple incoming edges. The last emitted
            // block's register values say nothing about this block's inputs.
            self.register_values.clear();
            code.push_str(&format!("{ind}{bi}u32 => {{\n"));
            let last = block.len().saturating_sub(1);
            let next = block_of.get(&block[last].address.wrapping_add(4)).copied();
            let mut terminated = false;
            for (i, inst) in block.iter().enumerate() {
                let is_branch =
                    matches!(inst.instruction.instruction_type, InstructionType::Branch);
                if i == last && is_branch {
                    let targets =
                        local_jumps.and_then(|jumps| jumps.get(&inst.address).map(Vec::as_slice));
                    code.push_str(&self.emit_terminator(entry, inst, next, &block_of, targets));
                    terminated = true;
                } else {
                    match self.generate_instruction(inst) {
                        Ok(c) => code.push_str(&c),
                        Err(_) => {
                            code.push_str(&format!("{ind}// untranslated 0x{:08X}\n", inst.raw))
                        }
                    }
                }
            }
            if !terminated {
                if let Some(next) = next {
                    code.push_str(&format!("{ind}__blk = {next}u32;\n"));
                } else {
                    code.push_str(&format!("{ind}return Ok(Some(ctx.get_register(3)));\n"));
                }
            }
            code.push_str(&format!("{ind}}}\n"));
        }
        code.push_str(&format!(
            "{ind}_ => return Ok(Some(ctx.get_register(3))),\n"
        ));
        code.push_str(&format!("{ind}}}\n")); // match
        code.push_str(&format!("{ind}}}\n")); // loop
        Ok(code)
    }

    /// Static intra-function branch target (relative `b`/`bc` only). `None` for
    /// absolute branches and register branches (blr/bctr).
    fn branch_target(inst: &DecodedInstruction) -> Option<u32> {
        let raw = inst.raw;
        if (raw >> 1) & 1 != 0 {
            return None; // absolute (AA=1)
        }
        match raw >> 26 {
            18 => {
                let disp = ((raw & 0x03FF_FFFC) as i32) << 6 >> 6; // sign-extend 26-bit
                Some(inst.address.wrapping_add(disp as u32))
            }
            16 => {
                let disp = ((raw & 0x0000_FFFC) as i32) << 16 >> 16; // sign-extend 16-bit
                Some(inst.address.wrapping_add(disp as u32))
            }
            _ => None,
        }
    }

    /// Emit the block terminator: set `__blk` to the next/target block, call+continue
    /// (bl), or return. `cur` is the current block index, `n` the block count.
    fn emit_terminator(
        &mut self,
        entry: u32,
        inst: &DecodedInstruction,
        next: Option<usize>,
        block_of: &HashMap<u32, usize>,
        local_targets: Option<&[u32]>,
    ) -> String {
        let ind = self.indent();
        let raw = inst.raw;
        let primary = raw >> 26;
        let next = if let Some(next) = next {
            format!("__blk = {next}u32;")
        } else {
            "return Ok(Some(ctx.get_register(3)));".to_string()
        };
        let ret = "return Ok(Some(ctx.get_register(3)));".to_string();
        let linked_dispatch = |target: &str| {
            let remember = if block_of.contains_key(&inst.address.wrapping_add(4)) {
                format!(
                    "ctx.remember_continuation(0x{:08X}, 0x{entry:08X}); ",
                    inst.address.wrapping_add(4)
                )
            } else {
                String::new()
            };
            format!(
                "{remember}let stack = ctx.get_register(1); match gcrecomp_core::runtime::finish_guest_call(call_function_by_address({target}, ctx, memory), 0x{resume:08X}u32, stack, ctx.get_register(1)) {{ Ok(Some(rv)) => ctx.set_register(3, rv), Ok(None) => (), Err(error) => {{ __blk = gcrecomp_core::runtime::resume_guest_block(error, BLOCKS, stack, ctx.get_register(1))?; continue; }} }}",
                resume = inst.address.wrapping_add(4)
            )
        };
        let dispatch = |tgt: u32| {
            format!(
                "if let Some(rv) = call_function_by_address(0x{tgt:08X}u32, ctx, memory)? {{ ctx.set_register(3, rv); }}"
            )
        };
        let call = |tgt: u32| {
            format!(
                "ctx.lr = 0x{resume:08X}u32; {dispatch}",
                dispatch = linked_dispatch(&format!("0x{tgt:08X}u32")),
                resume = inst.address.wrapping_add(4)
            )
        };

        match primary {
            18 => {
                let aa = (raw >> 1) & 1;
                let lk = raw & 1;
                let disp = ((raw & 0x03FF_FFFC) as i32) << 6 >> 6;
                let target = if aa != 0 {
                    disp as u32
                } else {
                    inst.address.wrapping_add(disp as u32)
                };
                if lk != 0 {
                    self.function_calls.push(target);
                    format!("{ind}{} {next}\n", call(target))
                } else if let Some(&tb) = block_of.get(&target) {
                    format!("{ind}__blk = {tb}u32;\n") // intra-function jump
                } else {
                    // Tail call out of the function, then return.
                    format!("{ind}{} {ret}\n", dispatch(target))
                }
            }
            16 => {
                let aa = (raw >> 1) & 1;
                let bo = (raw >> 21) & 0x1F;
                let bi = (raw >> 16) & 0x1F;
                let disp = ((raw & 0x0000_FFFC) as i32) << 16 >> 16;
                let target = inst.address.wrapping_add(disp as u32);

                // Optional CTR decrement + test (bdnz/bdz).
                let mut pre = String::new();
                let ctr_ok = if bo & 0x04 == 0 {
                    pre = format!("{ind}ctx.ctr = ctx.ctr.wrapping_sub(1);\n");
                    if bo & 0x02 != 0 {
                        "ctx.ctr == 0"
                    } else {
                        "ctx.ctr != 0"
                    }
                } else {
                    "true"
                };
                // Optional CR test. CR fields are MSB-first (LT=bit3, GT=2, EQ=1, SO=0).
                let cr_ok = if bo & 0x10 != 0 {
                    "true".to_string()
                } else {
                    format!(
                        "((ctx.get_cr_field({}) >> {}) & 1 != 0) == {}",
                        bi / 4,
                        3 - (bi % 4),
                        bo & 0x08 != 0
                    )
                };
                let taken = if aa == 0 {
                    match block_of.get(&target) {
                        Some(&tb) => format!("__blk = {tb}u32;"),
                        None => ret.clone(),
                    }
                } else {
                    ret.clone()
                };
                format!("{pre}{ind}if ({ctr_ok}) && ({cr_ok}) {{ {taken} }} else {{ {next} }}\n")
            }
            19 => {
                // Register-indirect branches: bclr (xo=16 — return via LR) and bctr
                // (xo=528 — branch to CTR: function pointers, C++ vtables, etc.).
                let xo = (raw >> 1) & 0x3FF;
                if xo == 50 {
                    return format!("{ind}return ctx.return_from_interrupt(memory, call_function_by_address);\n");
                }
                let bo = (raw >> 21) & 0x1F;
                let bi = (raw >> 16) & 0x1F;
                let lk = raw & 1;
                let cond = if bo & 0x10 != 0 {
                    "true".to_string()
                } else {
                    format!(
                        "((ctx.get_cr_field({}) >> {}) & 1 != 0) == {}",
                        bi / 4,
                        3 - (bi % 4),
                        bo & 0x08 != 0
                    )
                };
                let action = if xo == 528 {
                    if lk != 0 {
                        format!(
                            "ctx.lr = 0x{resume:08X}u32; {dispatch} {next}",
                            dispatch = linked_dispatch("ctx.ctr & !3"),
                            resume = inst.address.wrapping_add(4)
                        )
                    } else {
                        let dispatch = "if let Some(rv) = call_function_by_address(ctx.ctr & !3, ctx, memory)? { ctx.set_register(3, rv); } return Ok(Some(ctx.get_register(3)));";
                        if let Some(targets) = local_targets {
                            let mut action = String::from("match ctx.ctr & !3 { ");
                            for target in targets {
                                if let Some(block) = block_of.get(target) {
                                    action.push_str(&format!(
                                        "0x{target:08X}u32 => __blk = {block}u32, "
                                    ));
                                }
                            }
                            action.push_str(&format!("_ => {{ {dispatch} }} }}"));
                            action
                        } else {
                            dispatch.to_string()
                        }
                    }
                } else if lk != 0 {
                    // bclrl/blrl: indirect CALL via LR (target = LR, then LR := next).
                    // Common after `mtlr`. Treating this as a plain return (the old
                    // behavior) silently skipped these calls during boot.
                    format!(
                        "{{ let __t = ctx.lr & !3; ctx.lr = 0x{resume:08X}u32; {dispatch} }} {next}",
                        dispatch = linked_dispatch("__t"),
                        resume = inst.address.wrapping_add(4)
                    )
                } else {
                    // bclr/blr: return to the caller (the Rust function return).
                    ret.clone()
                };
                if bo & 0x10 != 0 {
                    format!("{ind}{action}\n")
                } else {
                    format!("{ind}if {cond} {{ {action} }} else {{ {next} }}\n")
                }
            }
            _ => format!("{ind}{ret}\n"),
        }
    }

    fn _build_basic_blocks<'a>(
        &self,
        instructions: &'a [DecodedInstruction],
    ) -> Result<Vec<Vec<&'a DecodedInstruction>>> {
        // Simple basic block construction: split at branches
        let mut blocks = Vec::new();
        let mut current_block = Vec::new();

        for inst in instructions {
            current_block.push(inst);

            // If this is a branch, end the block
            if matches!(inst.instruction.instruction_type, InstructionType::Branch) {
                blocks.push(current_block);
                current_block = Vec::new();
            }
        }

        // Add remaining instructions as final block
        if !current_block.is_empty() {
            blocks.push(current_block);
        }

        Ok(blocks)
    }

    fn generate_instruction(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let mut code = String::new();

        // ponytail: no per-instruction address comment. At ~840k instructions it
        // added ~840k lines (tens of MB) for zero correctness value and pushed
        // rustc toward OOM. The function name already carries its start address.

        match inst.instruction.instruction_type {
            InstructionType::Arithmetic => {
                code.push_str(&self.generate_arithmetic(inst)?);
            }
            InstructionType::Load | InstructionType::Store => {
                code.push_str(&self.generate_integer_transfer(inst)?);
            }
            InstructionType::Branch => {
                code.push_str(&self.generate_branch(inst)?);
            }
            InstructionType::Compare => {
                code.push_str(&self.generate_compare(inst)?);
            }
            InstructionType::Move => {
                code.push_str(&self.generate_move(inst)?);
            }
            InstructionType::System => {
                code.push_str(&self.generate_system(inst)?);
            }
            InstructionType::FloatingPoint => {
                code.push_str(&self.generate_floating_point(inst)?);
            }
            InstructionType::ConditionRegister => {
                code.push_str(&self.generate_condition_register(inst)?);
            }
            InstructionType::Shift => {
                code.push_str(&self.generate_shift(inst)?);
            }
            InstructionType::Rotate => {
                code.push_str(&self.generate_rotate(inst)?);
            }
            _ => {
                // Try to generate a generic instruction handler
                code.push_str(&self.generate_generic(inst)?);
            }
        }

        Ok(code)
    }

    fn generate_arithmetic(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let mut code = String::new();

        let opcode = inst.instruction.opcode;
        let xop = (inst.raw >> 1) & 1023;
        let xo = xop & 511;
        if opcode == 31 && matches!(xo, 8 | 10 | 40 | 74 | 104 | 106 | 136 | 138 | 202 | 234 | 266) {
            let dest = ((inst.raw >> 21) & 31) as u8;
            let ra = (inst.raw >> 16) & 31;
            let rb = (inst.raw >> 11) & 31;
            let subtract = matches!(xo, 8 | 40 | 74 | 104 | 106 | 136);
            let left = format!("{}ctx.get_register({ra})", if subtract { "!" } else { "" });
            let right = match xo {
                74 | 104 | 202 => "0".to_owned(),
                106 | 234 => "u32::MAX".to_owned(),
                _ => format!("ctx.get_register({rb})"),
            };
            let carry_in = match xo {
                8 | 40 | 104 => "1",
                10 | 266 => "0",
                _ => "(ctx.xer >> 29) & 1",
            };
            let update_carry = !matches!(xo, 40 | 104 | 266);
            let update_overflow = xop & 512 != 0;
            let record = if inst.raw & 1 != 0 {
                " ctx.record_integer_result(value);"
            } else {
                ""
            };
            self.set_register_value(dest, RegisterValue::Unknown);
            let expression = match (xo, update_overflow) {
                (40, false) => format!("{right}.wrapping_sub(ctx.get_register({ra}))"),
                (104, false) => format!("ctx.get_register({ra}).wrapping_neg()"),
                (266, false) => format!("{left}.wrapping_add({right})"),
                _ => format!(
                    "ctx.integer_sum({left}, {right}, {carry_in}, {update_carry}, {update_overflow})"
                ),
            };
            return Ok(format!(
                "{}{{ let value = {expression}; ctx.set_register({dest}, value);{record} }}\n",
                self.indent()
            ));
        }
        if opcode == 31 && matches!(xop, 28 | 60 | 124 | 284 | 316 | 412 | 444 | 476) {
            let rs = (inst.raw >> 21) & 31;
            let ra = (inst.raw >> 16) as u8 & 31;
            let rb = (inst.raw >> 11) & 31;
            let left = format!("ctx.get_register({rs})");
            let right = format!("ctx.get_register({rb})");
            let expression = match xop {
                28 => format!("{left} & {right}"),
                60 => format!("{left} & !{right}"),
                124 => format!("!({left} | {right})"),
                284 => format!("!({left} ^ {right})"),
                316 => format!("{left} ^ {right}"),
                412 => format!("{left} | !{right}"),
                444 => format!("{left} | {right}"),
                _ => format!("!({left} & {right})"),
            };
            self.set_register_value(ra, RegisterValue::Unknown);
            let record = if inst.raw & 1 != 0 {
                " ctx.record_integer_result(value);"
            } else {
                ""
            };
            return Ok(format!(
                "{}{{ let value = {expression}; ctx.set_register({ra}, value);{record} }}\n",
                self.indent()
            ));
        }
        if matches!(opcode, 12 | 13) {
            let dest = ((inst.raw >> 21) & 31) as u8;
            let source = (inst.raw >> 16) & 31;
            let immediate = inst.raw as i16 as i32 as u32;
            let record = if opcode == 13 {
                " ctx.record_integer_result(value);"
            } else {
                ""
            };
            self.set_register_value(dest, RegisterValue::Unknown);
            return Ok(format!(
                "{}{{ let (value, carry) = ctx.get_register({source}).overflowing_add({immediate}u32); ctx.xer = (ctx.xer & !(1u32 << 29)) | ((carry as u32) << 29); ctx.set_register({dest}, value);{record} }}\n",
                self.indent()));
        }
        if matches!(opcode, 14 | 15 | 24..=29) {
            let first = (inst.raw >> 21) as u8 & 31;
            let second = (inst.raw >> 16) as u8 & 31;
            let immediate = inst.raw as u16;
            let (dest, expression) = if opcode >= 24 {
                let value = if opcode & 1 != 0 {
                    u32::from(immediate) << 16
                } else {
                    u32::from(immediate)
                };
                let op = match opcode {
                    24 | 25 => "|",
                    26 | 27 => "^",
                    _ => "&",
                };
                (second, format!("ctx.get_register({first}) {op} {value}u32"))
            } else {
                let value = if opcode == 15 {
                    u32::from(immediate) << 16
                } else {
                    immediate as i16 as i32 as u32
                };
                let expression = if second == 0 {
                    format!("{value}u32")
                } else {
                    format!("ctx.get_register({second}).wrapping_add({value}u32)")
                };
                (first, expression)
            };
            self.set_register_value(dest, RegisterValue::Unknown);
            return Ok(if matches!(opcode, 28 | 29) {
                format!("{}{{ let value = {expression}; ctx.set_register({dest}, value); ctx.record_integer_result(value); }}\n", self.indent())
            } else {
                format!("{}ctx.set_register({dest}, {expression});\n", self.indent())
            });
        }

        // Unary X-form opcode-31 ops (operands `RA, RS`). These don't fit the
        // binary `rt = ra OP rb` shape below; decode the register fields straight
        // from the raw word. cntlzw was being mistranslated as an add, which broke
        // any function using it (e.g. number classification) and hung the boot.
        if inst.instruction.opcode == 31 {
            let ext = (inst.raw >> 1) & 0x3FF;
            let rs = (inst.raw >> 21) & 0x1F; // RS (source)
            let ra = (inst.raw >> 16) & 0x1F; // RA (destination)
            let unary = match ext {
                26 => Some(format!("ctx.get_register({rs}).leading_zeros()")), // cntlzw
                922 => Some(format!("ctx.get_register({rs}) as i16 as i32 as u32")), // extsh
                954 => Some(format!("ctx.get_register({rs}) as i8 as i32 as u32")), // extsb
                _ => None,
            };
            if let Some(expr) = unary {
                self.set_register_value(ra as u8, RegisterValue::Unknown);
                let record = if inst.raw & 1 != 0 {
                    " ctx.record_integer_result(value);"
                } else {
                    ""
                };
                return Ok(format!(
                    "{}{{ let value = {expr}; ctx.set_register({ra}, value);{record} }}\n",
                    self.indent()
                ));
            }
        }

        if inst.instruction.operands.len() < 2 {
            anyhow::bail!("Arithmetic instruction requires at least 2 operands");
        }

        let rt_reg = match &inst.instruction.operands[0] {
            Operand::Register(r) => *r,
            _ => anyhow::bail!("First operand must be a register"),
        };

        let ra_reg = match &inst.instruction.operands[1] {
            Operand::Register(r) => *r,
            _ => anyhow::bail!("Second operand must be a register"),
        };

        // Determine operation based on opcode and extended opcode.
        // addic. updates CR0.
        let (op, update_cr) = match inst.instruction.opcode {
            7 => ("*", false),   // mulli
            8 => ("rsb", false), // subfic: rt = simm - ra (reverse subtract)
            31 => {
                // Extended opcode - decode from instruction
                let ext_opcode = (inst.raw >> 1) & 0x3FF;
                match ext_opcode {
                    28 => ("&", false),        // and
                    444 => ("|", false),       // or
                    316 => ("^", false),       // xor
                    235 | 75 => ("*", false),  // mullw / mulhw
                    233 => ("*", false),       // mulhw (dup)
                    459 | 491 => ("/", false), // divwu / divw
                    536 => (">>", false),      // srw
                    24 => ("<<", false),       // slw
                    792 => (">>", false),      // sraw
                    _ => ("+", false),
                }
            }
            _ => ("+", false),
        };

        // Get second operand (register or immediate)
        let (rb_expr, rb_value) = if inst.instruction.operands.len() > 2 {
            match &inst.instruction.operands[2] {
                Operand::Register(r) => {
                    let reg_val = self.get_register_value(*r);
                    (format!("ctx.get_register({})", r), reg_val)
                }
                Operand::Immediate(i) => {
                    let val = *i as u32;
                    (format!("{}u32", val), Some(RegisterValue::Constant(val)))
                }
                Operand::Immediate32(i) => {
                    let val = *i as u32;
                    (format!("{}u32", val), Some(RegisterValue::Constant(val)))
                }
                _ => ("0u32".to_string(), Some(RegisterValue::Constant(0))),
            }
        } else {
            ("0u32".to_string(), Some(RegisterValue::Constant(0)))
        };

        // Build the operation expression. Use wrapping_* for +/-/* (modular CPU
        // arithmetic) and checked_div for division so we never emit code that
        // panics at runtime (rustc's unconditional_panic lint is a hard error).
        let ra_get = format!("ctx.get_register({})", ra_reg);
        let operation_code = match op {
            "<<" => format!("{}.wrapping_shl({})", ra_get, rb_expr),
            ">>" => format!("{}.wrapping_shr({})", ra_get, rb_expr),
            "/" => format!("{}.checked_div({}).unwrap_or(0)", ra_get, rb_expr),
            "rsb" => format!("({}).wrapping_sub({})", rb_expr, ra_get), // simm - ra
            "+" => format!("{}.wrapping_add({})", ra_get, rb_expr),
            "-" => format!("{}.wrapping_sub({})", ra_get, rb_expr),
            "*" => format!("{}.wrapping_mul({})", ra_get, rb_expr),
            _ => format!("{} {} {}", ra_get, op, rb_expr), // & | ^
        };

        // Optimize: if both operands are constants, compute at compile time
        let ra_value = self.get_register_value(ra_reg);
        if let (Some(RegisterValue::Constant(a)), Some(RegisterValue::Constant(b))) =
            (ra_value, rb_value)
        {
            let result = match op {
                "+" => a.wrapping_add(b),
                "-" => a.wrapping_sub(b),
                "rsb" => b.wrapping_sub(a),
                "*" => a.wrapping_mul(b),
                "/" => a.checked_div(b).unwrap_or(0),
                "&" => a & b,
                "|" => a | b,
                "^" => a ^ b,
                "<<" => a.wrapping_shl(b),
                ">>" => a.wrapping_shr(b),
                _ => a,
            };
            code.push_str(&self.indent());
            code.push_str(&format!(
                "ctx.set_register({}, {}u32); // Optimized: constant folding\n",
                rt_reg, result
            ));
            self.set_register_value(rt_reg, RegisterValue::Constant(result));
        } else {
            code.push_str(&self.indent());
            code.push_str(&format!(
                "ctx.set_register({}, {});\n",
                rt_reg, operation_code
            ));
            self.set_register_value(rt_reg, RegisterValue::Unknown);
        }

        // Update condition register if needed
        if update_cr {
            code.push_str(&self.indent());
            code.push_str(&format!("let result = ctx.get_register({});\n", rt_reg));
            code.push_str(&self.indent());
            code.push_str("let cr_field = if result == 0 { 0x2u8 } else if (result as i32) < 0 { 0x8u8 } else { 0x4u8 };\n");
            code.push_str(&self.indent());
            code.push_str("ctx.set_cr_field(0, cr_field);\n");
        }

        Ok(code)
    }

    fn get_register_value(&self, reg: u8) -> Option<RegisterValue> {
        self.register_values.get(&reg).cloned()
    }

    fn set_register_value(&mut self, reg: u8, value: RegisterValue) {
        self.register_values.insert(reg, value);
    }

    fn generate_integer_transfer(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let word = inst.raw;
        let opcode = word >> 26;
        let register = ((word >> 21) & 31) as u8;
        let base = ((word >> 16) & 31) as u8;
        let load = matches!(inst.instruction.instruction_type, InstructionType::Load);
        let (width, update, signed) = if opcode == 31 {
            match (word >> 1) & 1023 {
                23 | 151 => (32, false, false),
                55 | 183 => (32, true, false),
                87 | 215 => (8, false, false),
                119 | 247 => (8, true, false),
                279 | 407 => (16, false, false),
                311 | 439 => (16, true, false),
                343 => (16, false, true),
                375 => (16, true, true),
                _ => anyhow::bail!("Unsupported indexed integer transfer"),
            }
        } else {
            match opcode {
                32..=45 => {
                    let width = match opcode {
                        32 | 33 | 36 | 37 => 32,
                        34 | 35 | 38 | 39 => 8,
                        _ => 16,
                    };
                    (width, opcode & 1 != 0, matches!(opcode, 42 | 43))
                }
                46 | 47 => (32, false, false),
                _ => anyhow::bail!("Unsupported integer transfer"),
            }
        };
        anyhow::ensure!(
            !update || base != 0 && (!load || base != register),
            "Invalid update registers"
        );
        let displacement = if opcode == 31 {
            format!("ctx.get_register({})", (word >> 11) & 31)
        } else {
            format!("{}u32", word as i16 as i32 as u32)
        };
        let address = if base == 0 {
            displacement
        } else {
            format!("ctx.get_register({base}).wrapping_add({displacement})")
        };
        let ind = self.indent();
        if matches!(opcode, 46 | 47) {
            let operation = if load {
                "ctx.set_register(reg, memory.read_u32(addr).unwrap_or(0));"
            } else {
                "let _ = memory.write_u32(addr, ctx.get_register(reg));"
            };
            if load {
                for reg in register..32 {
                    self.set_register_value(reg, RegisterValue::Unknown);
                }
            }
            return Ok(format!(
                "{ind}{{ let mut addr = {address}; for reg in {register}u8..32 {{ {operation} addr = addr.wrapping_add(4); }} }}\n"
            ));
        }
        let operation = if load {
            self.set_register_value(register, RegisterValue::Unknown);
            let extend = if signed {
                " as i16 as i32 as u32"
            } else if width != 32 {
                " as u32"
            } else {
                ""
            };
            format!(
                "ctx.set_register({register}, memory.read_u{width}(addr).unwrap_or(0){extend});"
            )
        } else {
            let cast = if width == 32 {
                String::new()
            } else {
                format!(" as u{width}")
            };
            format!("let _ = memory.write_u{width}(addr, ctx.get_register({register}){cast});")
        };
        let update_base = if update {
            self.set_register_value(base, RegisterValue::Unknown);
            format!(" ctx.set_register({base}, addr);")
        } else {
            String::new()
        };
        Ok(format!(
            "{ind}{{ let addr = {address}; {operation}{update_base} }}\n"
        ))
    }

    fn generate_branch(&mut self, inst: &DecodedInstruction) -> Result<String> {
        // Dispatch on the primary opcode, NOT on operand count: opcode 18 (`b`/`bl`)
        // carries 3 operands [LI, AA, LK] and used to be mis-routed to the
        // conditional path, fail, and emit a ~13-line comment block per branch.
        // That was ~54% of the generated file. This compact, opcode-driven form
        // emits 1-2 real lines per branch.
        let mut code = String::new();
        let raw = inst.raw;
        let primary = raw >> 26;

        match primary {
            18 => {
                // b / ba / bl / bla. The decoder stores LI already shifted right by 2
                // (a word offset) in operand 0; multiply back to a byte displacement.
                let li_words = match inst.instruction.operands.first() {
                    Some(Operand::Immediate32(li)) => *li,
                    Some(Operand::Address(a)) => (*a as i32) >> 2,
                    _ => 0,
                };
                let aa = (raw >> 1) & 1;
                let lk = raw & 1;
                let disp = li_words.wrapping_mul(4);
                let target = if aa != 0 {
                    disp as u32
                } else {
                    inst.address.wrapping_add(disp as u32)
                };

                if lk != 0 {
                    // bl: call. lr = return address; dispatch; r3 carries the result.
                    self.function_calls.push(target);
                    code.push_str(&self.indent());
                    code.push_str(&format!(
                        "ctx.lr = 0x{:08X}u32;\n",
                        inst.address.wrapping_add(4)
                    ));
                    code.push_str(&self.indent());
                    code.push_str(&format!(
                        "if let Some(rv) = call_function_by_address(0x{:08X}u32, ctx, memory)? {{ ctx.set_register(3, rv); }}\n",
                        target
                    ));
                } else {
                    // b: unconditional. Straight-line codegen can't model intra-function
                    // jumps, so record the target in pc and end the function.
                    code.push_str(&self.indent());
                    code.push_str(&format!("ctx.pc = 0x{:08X}u32;\n", target));
                    code.push_str(&self.indent());
                    code.push_str("return Ok(Some(ctx.get_register(3)));\n");
                }
            }
            16 => {
                // bc: conditional branch. Test the CR bit selected by BI; if taken,
                // end the function (we don't reconstruct the jump target's block).
                let bi = match inst.instruction.operands.get(1) {
                    Some(Operand::Condition(c)) => *c,
                    _ => 0,
                };
                code.push_str(&self.indent());
                code.push_str(&format!(
                    "if (ctx.get_cr_field({}) >> {}) & 1 != 0 {{ return Ok(Some(ctx.get_register(3))); }}\n",
                    bi / 4,
                    bi % 4
                ));
            }
            _ => {
                // blr / bctr / bclr (opcode 19) and any other branch: return.
                code.push_str(&self.indent());
                code.push_str("return Ok(Some(ctx.get_register(3)));\n");
            }
        }

        Ok(code)
    }

    fn generate_compare(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let mut code = String::new();

        if inst.instruction.operands.len() < 2 {
            anyhow::bail!("Compare instruction requires at least 2 operands");
        }

        let bf = match &inst.instruction.operands[0] {
            Operand::Condition(c) => *c,
            _ => 0, // Default to CR0
        };

        let ra_reg = match &inst.instruction.operands[1] {
            Operand::Register(r) => *r,
            _ => anyhow::bail!("Second operand must be a register"),
        };

        let is_unsigned = match inst.instruction.opcode {
            10 => true, // cmplwi
            31 => (inst.raw >> 1) & 1023 == 32, // cmplw
            _ => false,
        };
        let compare_value = if inst.instruction.operands.len() > 2 {
            match &inst.instruction.operands[2] {
                Operand::Register(rb) => {
                    format!("ctx.get_register({})", rb)
                }
                Operand::Immediate(i) if is_unsigned => format!("{}u32", *i as u16),
                Operand::Immediate(i) => {
                    let val = *i as i32;
                    format!("{}i32", val)
                }
                _ => "0i32".to_string(),
            }
        } else {
            "0i32".to_string()
        };

        code.push_str(&self.indent());
        code.push_str(&format!(
            "let ra_val = ctx.get_register({}) as {};\n",
            ra_reg,
            if is_unsigned { "u32" } else { "i32" }
        ));
        code.push_str(&self.indent());
        code.push_str(&format!(
            "let rb_val = {} as {};\n",
            compare_value,
            if is_unsigned { "u32" } else { "i32" }
        ));

        // Set condition register field (LT, GT, EQ bits)
        code.push_str(&self.indent());
        code.push_str("let cr_field = if ra_val < rb_val {\n");
        self.indent_level += 1;
        code.push_str(&self.indent());
        code.push_str("0x8u8 // Less than\n");
        self.indent_level -= 1;
        code.push_str(&self.indent());
        code.push_str("} else if ra_val > rb_val {\n");
        self.indent_level += 1;
        code.push_str(&self.indent());
        code.push_str("0x4u8 // Greater than\n");
        self.indent_level -= 1;
        code.push_str(&self.indent());
        code.push_str("} else {\n");
        self.indent_level += 1;
        code.push_str(&self.indent());
        code.push_str("0x2u8 // Equal\n");
        self.indent_level -= 1;
        code.push_str(&self.indent());
        code.push_str("};\n");
        code.push_str(&self.indent());
        code.push_str(&format!("ctx.set_cr_field({}, cr_field | (ctx.xer >> 31) as u8);\n", bf));

        Ok(code)
    }

    fn generate_move(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let mut code = String::new();

        if inst.instruction.operands.is_empty() {
            anyhow::bail!("Move instruction requires at least one operand");
        }

        // Handle move from/to link register (mflr/mtlr)
        if inst.instruction.operands.len() == 1 {
            let reg = match &inst.instruction.operands[0] {
                Operand::Register(r) => *r,
                _ => anyhow::bail!("Move operand must be a register"),
            };

            // Check if this is mflr (move from link register) or mtlr (move to link register)
            // This would be determined by the opcode, but for now we'll handle both
            code.push_str(&self.indent());
            code.push_str(&format!(
                "ctx.set_register({}, ctx.lr); // Move from/to link register\n",
                reg
            ));
        }

        Ok(code)
    }

    fn generate_floating_point(&mut self, inst: &DecodedInstruction) -> Result<String> {
        // Opcode-driven, decoding register fields straight from the raw word.
        // FP load/store carry a D(RA) immediate (3 operands) and used to be
        // mis-routed by operand count and dropped — ~84k of the game's instructions.
        let raw = inst.raw;
        let primary = raw >> 26;
        let frt = (raw >> 21) & 0x1F; // FRT / FRS
        let ra = (raw >> 16) & 0x1F; // RA (load/store) or FRA (arith)
        let frb = (raw >> 11) & 0x1F; // FRB
        let frc = (raw >> 6) & 0x1F; // FRC (multiply-add)
        let d = (raw & 0xFFFF) as i16 as i32; // signed displacement
        let ind = self.indent();

        // D-form effective address: (RA|0) + D.
        let ea = if ra == 0 {
            format!("{}u32", d as u32)
        } else {
            format!("ctx.get_register({}).wrapping_add({}i32 as u32)", ra, d)
        };

        let mut code = String::new();
        match primary {
            48 | 49 => code.push_str(&format!(
                "{ind}{{ let v = f32::from_bits(memory.read_u32({ea}).unwrap_or(0)); ctx.set_fpr({frt}, v as f64); }}\n"
            )),
            50 | 51 => code.push_str(&format!(
                "{ind}ctx.set_fpr({frt}, f64::from_bits(memory.read_u64({ea}).unwrap_or(0)));\n"
            )),
            52 | 53 => code.push_str(&format!(
                "{ind}memory.write_u32({ea}, (ctx.get_fpr({frt}) as f32).to_bits()).unwrap_or(());\n"
            )),
            54 | 55 => code.push_str(&format!(
                "{ind}memory.write_u64({ea}, ctx.get_fpr({frt}).to_bits()).unwrap_or(());\n"
            )),
            56 | 57 | 60 | 61 => {
                let displacement = ((raw << 20) as i32) >> 20;
                let single = raw & (1 << 15) != 0;
                let gqr = (raw >> 12) & 7;
                let base = if ra == 0 {
                    "0u32".to_string()
                } else {
                    format!("ctx.get_register({ra})")
                };
                let operation = if primary < 60 {
                    "load_quantized_pair"
                } else {
                    "store_quantized_pair"
                };
                code.push_str(&format!(
                    "{ind}{{ let addr = {base}.wrapping_add({}u32); ctx.{operation}(memory, addr, {frt}, {single}, {gqr})?;",
                    displacement as u32
                ));
                if primary & 1 != 0 {
                    code.push_str(&format!(" ctx.set_register({ra}, addr);"));
                }
                code.push_str(" }\n");
            }
            4 | 59 | 63 => {
                // Extended FP arithmetic (single=59, double=63, paired-single=4
                // approximated as scalar).
                let a_form = (raw >> 1) & 0x1F; // 5-bit XO for A-form ops
                let x_form = (raw >> 1) & 0x3FF; // 10-bit XO for X-form ops
                if x_form == 0 || x_form == 32 {
                    // fcmpu / fcmpo: compare FRA,FRB into CR field BF.
                    let bf = (raw >> 23) & 0x7;
                    code.push_str(&format!(
                        "{ind}{{ let a = ctx.get_fpr({ra}); let b = ctx.get_fpr({frb}); ctx.set_cr_field({bf}, if a < b {{ 0x8u8 }} else if a > b {{ 0x4u8 }} else {{ 0x2u8 }}); }}\n"
                    ));
                } else {
                    let expr = match a_form {
                        21 => format!("ctx.get_fpr({ra}) + ctx.get_fpr({frb})"), // fadd(s)
                        20 => format!("ctx.get_fpr({ra}) - ctx.get_fpr({frb})"), // fsub(s)
                        25 => format!("ctx.get_fpr({ra}) * ctx.get_fpr({frc})"), // fmul(s)
                        18 => format!("ctx.get_fpr({ra}) / ctx.get_fpr({frb})"), // fdiv(s)
                        29 => format!("ctx.get_fpr({ra}) * ctx.get_fpr({frc}) + ctx.get_fpr({frb})"), // fmadd(s)
                        28 => format!("ctx.get_fpr({ra}) * ctx.get_fpr({frc}) - ctx.get_fpr({frb})"), // fmsub(s)
                        31 => format!("-(ctx.get_fpr({ra}) * ctx.get_fpr({frc}) + ctx.get_fpr({frb}))"), // fnmadd(s)
                        30 => format!("-(ctx.get_fpr({ra}) * ctx.get_fpr({frc}) - ctx.get_fpr({frb}))"), // fnmsub(s)
                        _ => match x_form {
                            72 => format!("ctx.get_fpr({frb})"),         // fmr (move)
                            40 => format!("-ctx.get_fpr({frb})"),        // fneg
                            264 => format!("ctx.get_fpr({frb}).abs()"),  // fabs
                            136 => format!("-ctx.get_fpr({frb}).abs()"), // fnabs
                            12 => format!("ctx.get_fpr({frb}) as f32 as f64"), // frsp
                            _ => format!("ctx.get_fpr({frb})"),          // approximate: copy FRB
                        },
                    };
                    code.push_str(&format!("{ind}ctx.set_fpr({frt}, {expr});\n"));
                }
            }
            _ => {
                // Any other FP-typed instruction: approximate as a copy so it still
                // emits real code rather than a stub.
                code.push_str(&format!("{ind}ctx.set_fpr({frt}, ctx.get_fpr({frb}));\n"));
            }
        }

        Ok(code)
    }

    fn generate_condition_register(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let mut code = String::new();

        if inst.instruction.operands.len() == 1 {
            // Move from/to condition register
            let reg = match &inst.instruction.operands[0] {
                Operand::Register(r) => *r,
                _ => anyhow::bail!("Operand must be register"),
            };
            code.push_str(&self.indent());
            if (inst.raw >> 1) & 1023 == 144 {
                let fields = (inst.raw >> 12) & 0xFF;
                code.push_str(&format!(
                    "ctx.set_cr_fields({fields}, ctx.get_register({reg}));\n"
                ));
            } else {
                self.set_register_value(reg, RegisterValue::Unknown);
                code.push_str(&format!("ctx.set_register({reg}, ctx.cr);\n"));
            }
        } else if inst.instruction.operands.len() == 3 {
            // CR logical operations (crand, cror, etc.)
            let bt = match &inst.instruction.operands[0] {
                Operand::Condition(c) => *c,
                _ => anyhow::bail!("First operand must be condition"),
            };
            let ba = match &inst.instruction.operands[1] {
                Operand::Condition(c) => *c,
                _ => anyhow::bail!("Second operand must be condition"),
            };
            let bb = match &inst.instruction.operands[2] {
                Operand::Condition(c) => *c,
                _ => anyhow::bail!("Third operand must be condition"),
            };

            code.push_str(&self.indent());
            code.push_str(&format!("let cr_a = ctx.get_cr_field({});\n", ba / 4));
            code.push_str(&self.indent());
            code.push_str(&format!("let cr_b = ctx.get_cr_field({});\n", bb / 4));
            // Determine operation based on extended opcode
            let ext_opcode = (inst.raw >> 1) & 0x3FF;
            let cr_op = match ext_opcode {
                257 => "&", // crand
                449 => "|", // cror
                193 => "^", // crxor
                225 => "&", // crnand (result = !(cr_a & cr_b))
                33 => "|",  // crnor (result = !(cr_a | cr_b))
                289 => "^", // creqv (result = !(cr_a ^ cr_b))
                129 => "&", // crandc (result = cr_a & !cr_b)
                417 => "|", // crorc (result = cr_a | !cr_b)
                _ => "&",   // Default to AND
            };

            code.push_str(&self.indent());
            if ext_opcode == 225 || ext_opcode == 33 || ext_opcode == 289 {
                // NAND, NOR, or EQV - need to negate result
                code.push_str(&format!(
                    "let cr_result = !(ctx.get_cr_field({}) {} ctx.get_cr_field({}));\n",
                    ba / 4,
                    cr_op,
                    bb / 4
                ));
            } else if ext_opcode == 129 {
                // AND with complement
                code.push_str(&format!(
                    "let cr_result = ctx.get_cr_field({}) & !ctx.get_cr_field({});\n",
                    ba / 4,
                    bb / 4
                ));
            } else if ext_opcode == 417 {
                // OR with complement
                code.push_str(&format!(
                    "let cr_result = ctx.get_cr_field({}) | !ctx.get_cr_field({});\n",
                    ba / 4,
                    bb / 4
                ));
            } else {
                code.push_str(&format!(
                    "let cr_result = ctx.get_cr_field({}) {} ctx.get_cr_field({});\n",
                    ba / 4,
                    cr_op,
                    bb / 4
                ));
            }
            code.push_str(&self.indent());
            code.push_str(&format!("ctx.set_cr_field({}, cr_result);\n", bt / 4));
        }

        Ok(code)
    }

    fn generate_shift(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let word = inst.raw;
        let xo = (word >> 1) & 1023;
        let source = (word >> 21) & 31;
        let dest = ((word >> 16) & 31) as u8;
        let amount = (word >> 11) & 31;
        let shift = if xo == 824 {
            format!("{amount}u32")
        } else {
            format!("ctx.get_register({amount}) & 63")
        };
        let expr = match xo {
            24 => "source.checked_shl(shift).unwrap_or(0)",
            536 => "source.checked_shr(shift).unwrap_or(0)",
            792 | 824 => "ctx.shift_right_arithmetic_word(source, shift)",
            _ => anyhow::bail!("Unsupported word shift"),
        };
        let record = if word & 1 != 0 {
            " ctx.record_integer_result(value);"
        } else {
            ""
        };
        self.set_register_value(dest, RegisterValue::Unknown);
        Ok(format!(
            "{}{{ let source = ctx.get_register({source}); let shift = {shift}; let value = {expr}; ctx.set_register({dest}, value);{record} }}\n",
            self.indent()
        ))
    }

    fn generate_rotate(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let mut code = String::new();

        if inst.instruction.operands.len() < 4 {
            anyhow::bail!("Rotate instruction requires 4 operands");
        }

        let rs = match &inst.instruction.operands[0] {
            Operand::Register(r) => *r,
            _ => anyhow::bail!("First operand must be register"),
        };
        let ra = match &inst.instruction.operands[1] {
            Operand::Register(r) => *r,
            _ => anyhow::bail!("Second operand must be register"),
        };
        let sh = match &inst.instruction.operands[2] {
            Operand::ShiftAmount(s) => format!("{s}u32"),
            Operand::Register(r) if inst.instruction.opcode == 23 => {
                format!("ctx.get_register({r})")
            }
            _ => anyhow::bail!("Third operand must be shift amount"),
        };
        let mask = match &inst.instruction.operands[3] {
            Operand::Mask(m) => *m,
            _ => anyhow::bail!("Fourth operand must be mask"),
        };

        let merge = if inst.instruction.opcode == 20 {
            format!(" | (ctx.get_register({ra}) & !0x{mask:08X}u32)")
        } else {
            String::new()
        };
        let record = if inst.raw & 1 != 0 {
            " ctx.record_integer_result(value);"
        } else {
            ""
        };
        code.push_str(&format!(
            "{}{{ let value = (ctx.get_register({rs}).rotate_left({sh}) & 0x{mask:08X}u32){merge}; ctx.set_register({ra}, value);{record} }}\n",
            self.indent()));
        self.set_register_value(ra, RegisterValue::Unknown);

        Ok(code)
    }

    fn generate_system(&mut self, inst: &DecodedInstruction) -> Result<String> {
        let mut code = String::new();

        // mtspr/mfspr (opcode 31, ext 467/339): move to/from a special register.
        // Only mtlr/mflr were handled before, so mtctr was a no-op — which broke
        // EVERY bctr/bctrl (function pointers, vtables, the C++ constructor loop).
        if inst.instruction.opcode == 31 {
            let ext = (inst.raw >> 1) & 0x3FF;
            let reg = ((inst.raw >> 21) & 31) as u8;
            let spr = ((inst.raw >> 16) & 31) | (((inst.raw >> 11) & 31) << 5);
            let ind = self.indent();
            match ext {
                83 => {
                    self.set_register_value(reg, RegisterValue::Unknown);
                    return Ok(format!("{ind}ctx.set_register({reg}, ctx.msr);\n"));
                }
                146 => return Ok(format!("{ind}ctx.msr = ctx.get_register({reg});\n")),
                371 if matches!(spr, 268 | 269) => {
                    self.set_register_value(reg, RegisterValue::Unknown);
                    let shift = if spr == 268 { 0 } else { 32 };
                    return Ok(format!(
                        "{ind}ctx.set_register({reg}, (ctx.timebase() >> {shift}) as u32);\n"
                    ));
                }
                _ => {}
            }
            if ext == 467 || ext == 339 {
                if ext == 339 {
                    self.set_register_value(reg, RegisterValue::Unknown);
                }
                let gqr;
                let field = match spr {
                    1 => Some("xer"),
                    8 => Some("lr"),
                    9 => Some("ctr"),
                    26 => Some("srr0"),
                    27 => Some("srr1"),
                    912..=919 => {
                        gqr = format!("gqr[{}]", spr - 912);
                        Some(gqr.as_str())
                    }
                    _ => None,
                };
                return Ok(if ext == 467 {
                    // mtspr: write modeled SPRs; ignore the rest (HID/L2CR/etc.).
                    match field {
                        Some(f) => {
                            format!("{}ctx.{} = ctx.get_register({});\n", self.indent(), f, reg)
                        }
                        None => format!("{}// mtspr {} ignored (unmodeled)\n", self.indent(), spr),
                    }
                } else {
                    // mfspr: unmodeled SPRs (L2CR, HID, timebase, ...) read as 0 so
                    // that hardware-wait loops (e.g. polling the L2 invalidate bit)
                    // exit instead of spinning forever.
                    match field {
                        Some(f) => {
                            format!("{}ctx.set_register({}, ctx.{});\n", self.indent(), reg, f)
                        }
                        None => format!("{}ctx.set_register({}, 0u32);\n", self.indent(), reg),
                    }
                });
            }
        }

        // Handle system instructions
        if !inst.instruction.operands.is_empty() {
            if let Operand::SpecialRegister(spr) = &inst.instruction.operands[0] {
                code.push_str(&self.indent());
                code.push_str(&format!("// System register operation: SPR {}\n", spr));
                if inst.instruction.operands.len() > 1 {
                    if let Operand::Register(rt) = &inst.instruction.operands[1] {
                        code.push_str(&self.indent());
                        code.push_str(&format!("// Move from/to SPR {} to/from r{}\n", spr, rt));
                    }
                }
            } else {
                code.push_str(&self.indent());
                code.push_str("// Cache control or memory synchronization\n");
            }
        } else {
            code.push_str(&self.indent());
            code.push_str(&format!(
                "// System instruction: opcode 0x{:02X}\n",
                inst.instruction.opcode
            ));
            code.push_str(&self.indent());
            code.push_str("// System instructions typically require special handling\n");
        }

        Ok(code)
    }

    fn generate_generic(&mut self, inst: &DecodedInstruction) -> Result<String> {
        // ponytail: one comment line for an unmodelled instruction (was ~4).
        Ok(format!(
            "{}// untranslated 0x{:08X} (type {:?})\n",
            self.indent(),
            inst.raw,
            inst.instruction.instruction_type
        ))
    }

    fn _type_to_rust(&self, ty: &crate::recompiler::analysis::TypeInfo) -> String {
        match ty {
            crate::recompiler::analysis::TypeInfo::Void => "()".to_string(),
            crate::recompiler::analysis::TypeInfo::Integer { signed, size } => {
                match (*signed, *size) {
                    (true, 8) => "i8".to_string(),
                    (false, 8) => "u8".to_string(),
                    (true, 16) => "i16".to_string(),
                    (false, 16) => "u16".to_string(),
                    (true, 32) => "i32".to_string(),
                    (false, 32) => "u32".to_string(),
                    (true, 64) => "i64".to_string(),
                    (false, 64) => "u64".to_string(),
                    _ => "u32".to_string(),
                }
            }
            crate::recompiler::analysis::TypeInfo::Pointer { pointee } => {
                format!("*mut {}", self._type_to_rust(pointee))
            }
            _ => "u32".to_string(),
        }
    }

    pub fn sanitize_identifier(&self, name: &str) -> String {
        name.replace([' ', '-', '.'], "_")
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_')
            .collect()
    }

    fn indent(&self) -> String {
        "    ".repeat(self.indent_level)
    }
}

impl Default for CodeGenerator {
    fn default() -> Self {
        Self::new()
    }
}

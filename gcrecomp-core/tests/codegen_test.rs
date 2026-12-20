//! Unit tests for code generation

use gcrecomp_core::recompiler::analysis::FunctionMetadata;
use gcrecomp_core::recompiler::codegen::CodeGenerator;
use gcrecomp_core::recompiler::decoder::{DecodedInstruction, Instruction, InstructionType};
use gcrecomp_core::recompiler::ghidra::{FunctionInfo, GhidraAnalysis};
use gcrecomp_core::recompiler::pipeline::{PipelineContext, RecompilationPipeline};
use smallvec::SmallVec;

fn _create_test_instruction(opcode: u32, inst_type: InstructionType) -> DecodedInstruction {
    DecodedInstruction {
        instruction: Instruction {
            opcode,
            instruction_type: inst_type,
            operands: SmallVec::new(),
        },
        address: 0x80000000,
        raw: opcode << 26,
    }
}

#[test]
fn test_codegen_initialization() {
    // Just verify that codegen can be created
    let _codegen = CodeGenerator::new();
}

#[test]
fn test_codegen_with_optimizations() {
    let _codegen = CodeGenerator::new().with_optimizations(true);
}

#[test]
fn test_codegen_without_optimizations() {
    let _codegen = CodeGenerator::new().with_optimizations(false);
}

#[test]
fn test_generate_function_empty() {
    let mut codegen = CodeGenerator::new();
    let metadata = FunctionMetadata {
        address: 0x80000000,
        name: "test_function".to_string(),
        size: 0,
        calling_convention: "cdecl".to_string(),
        parameters: vec![],
        return_type: None,
        local_variables: vec![],
        basic_blocks: vec![],
    };

    let instructions = vec![];
    let result = codegen.generate_function(&metadata, &instructions);

    // Should generate at least function signature
    assert!(
        result.is_ok(),
        "Should generate function even with no instructions"
    );
    let code = result.unwrap();
    assert!(
        code.contains("test_function"),
        "Should include function name"
    );
    assert!(code.contains("pub fn"), "Should be a public function");
}

#[test]
fn ghidra_entry_with_an_earlier_block() {
    let start = 0x8000_4000;
    let entry = start + 12;
    let instructions = [
        0x3863_0007,
        0x4e80_0020,
        0x3860_007b, // shared block, then a gap
        0x3860_002a,
        0x4bff_fff0, // li r3,42; b shared block
    ]
    .into_iter()
    .enumerate()
    .map(|(i, word)| Instruction::decode(word, start + i as u32 * 4).unwrap())
    .collect();
    let function = FunctionInfo {
        address: entry,
        name: "sub_8000400c".to_string(),
        size: 16,
        body_ranges: Some(vec![start..start + 8, entry..entry + 8]),
        calling_convention: "default".to_string(),
        parameters: vec![],
        return_type: None,
        local_variables: vec![],
        basic_blocks: vec![],
    };
    let mut pipeline = PipelineContext {
        instructions: Some(instructions),
        ghidra_analysis: Some(GhidraAnalysis {
            functions: vec![function],
            symbols: vec![],
            decompiled_code: Default::default(),
            instructions: Default::default(),
        }),
        ..PipelineContext::default()
    };
    RecompilationPipeline::stage_generate_code(&mut pipeline).unwrap();
    let code = pipeline.rust_code.unwrap();
    assert!(code.contains("ctx.take_resume_block(BLOCKS, 0x8000400C)"));
    assert!(code.contains("ctx.set_register(3, 42u32);"));
    assert!(code.contains("ctx.set_register(3, ctx.get_register(3).wrapping_add(7u32));"));
    assert!(code.contains("__blk = 0u32;"));
    assert!(!code.contains("ctx.set_register(3, 123u32);"));
}

/// Generate a full function from raw PowerPC instruction words.
fn gen(words: &[u32]) -> String {
    let mut cg = CodeGenerator::new();
    let instrs: Vec<DecodedInstruction> = words
        .iter()
        .enumerate()
        .map(|(i, &w)| Instruction::decode(w, 0x8000_3000 + (i as u32) * 4).unwrap())
        .collect();
    let md = FunctionMetadata {
        address: 0x8000_3000,
        name: "f".to_string(),
        size: (words.len() * 4) as u32,
        calling_convention: "default".to_string(),
        parameters: vec![],
        return_type: None,
        local_variables: vec![],
        basic_blocks: vec![],
    };
    cg.generate_function(&md, &instrs).unwrap()
}

#[test]
fn test_bl_generates_real_call() {
    // bl +0x10 ; blr  — opcode 18 with LK set must dispatch a real call, not a stub.
    let code = gen(&[0x4800_0011, 0x4E80_0020]);
    assert!(
        code.contains("call_function_by_address"),
        "bl must emit a dispatcher call:\n{code}"
    );
    assert!(!code.contains("untranslated"), "no stubs:\n{code}");
}

#[test]
fn reports_execution_limits_and_propagates_call_errors() {
    let code = gen(&[0x4800_0011, 0x4200_0000, 0x4e80_0020]);
    assert!(code.contains("Guest watchdog expired at entry 0x80003000"));
    assert!(code.contains("const BLOCKS: &[u32] = &[0x80003000u32, 0x80003004u32, 0x80003008u32]"));
    assert!(code.contains("Guest execution limit exceeded in 0x80003000 at {pc:#010x}"));
    assert!(code.contains(
        "finish_guest_call(call_function_by_address(0x80003010u32, ctx, memory), 0x80003004u32, stack, ctx.get_register(1))"
    ));
}

#[test]
fn emits_interrupt_return_and_resumable_call() {
    let code = gen(&[
        0x7C7A_03A6, // mtsrr0 r3
        0x7C9B_03A6, // mtsrr1 r4
        0x7CAF_F120, // mtcrf 255,r5
        0x4800_0015, // bl out of line
        0x4C00_0064, // rfi
    ]);
    assert!(code.contains("ctx.srr0 = ctx.get_register(3)"));
    assert!(code.contains("ctx.srr1 = ctx.get_register(4)"));
    assert!(code.contains("ctx.set_cr_fields(255, ctx.get_register(5))"));
    assert!(code.contains(
        "finish_guest_call(call_function_by_address(0x80003020u32, ctx, memory), 0x80003010u32, stack, ctx.get_register(1))"
    ));
    assert!(code.contains("poll_guest_interrupt("));
    assert!(code.contains("return ctx.return_from_interrupt(memory, call_function_by_address)"));
}

#[test]
fn isync_does_not_interrupt_a_translated_basic_block() {
    let code = gen(&[0x4C00_012C, 0x3860_002A, 0x4C00_0064]);
    assert!(!code.contains("1u32 =>"));
    assert!(code.contains("ctx.set_register(3, 42u32)"));
    assert!(code.contains("return ctx.return_from_interrupt(memory, call_function_by_address)"));
}

#[test]
fn sign_extend_for_interrupt_table_index() {
    let code = gen(&[0x7C60_0734, 0x4e80_0020]);
    assert!(code.contains("ctx.get_register(3) as i16 as i32 as u32; ctx.set_register(0, value)"));
}

#[test]
fn emits_powerpc_word_shifts() {
    let shift = |xo: u32, rb: u32, rc: u32| 31 << 26 | 4 << 21 | 5 << 16 | rb << 11 | xo << 1 | rc;
    let code = gen(&[
        shift(24, 6, 1),
        shift(536, 7, 0),
        shift(792, 8, 0),
        shift(824, 9, 0),
        0x4e80_0020,
    ]);
    assert!(code.contains("ctx.get_register(6) & 63; let value = source.checked_shl(shift).unwrap_or(0); ctx.set_register(5, value); ctx.record_integer_result(value);"));
    assert!(code
        .contains("ctx.get_register(7) & 63; let value = source.checked_shr(shift).unwrap_or(0);"));
    assert!(code.contains(
        "ctx.get_register(8) & 63; let value = ctx.shift_right_arithmetic_word(source, shift);"
    ));
    assert!(code
        .contains("let shift = 9u32; let value = ctx.shift_right_arithmetic_word(source, shift);"));
}

#[test]
fn ghidra_split_branch_preserves_link_register() {
    let code = gen(&[0x4800_0010]);
    assert!(code.contains("call_function_by_address(0x80003010u32, ctx, memory)"));
    assert!(!code.contains("ctx.lr ="));
}

#[test]
fn test_fp_load_store_arith_translate() {
    // lfs f1,8(r3) ; fadds f1,f2,f3 ; stfs f1,8(r3) ; blr
    let code = gen(&[0xC023_0008, 0xEC22_182A, 0xD023_0008, 0x4E80_0020]);
    assert!(code.contains("set_fpr"), "lfs/fadds set an FPR:\n{code}");
    assert!(code.contains("read_u32"), "lfs reads memory:\n{code}");
    assert!(code.contains("write_u32"), "stfs writes memory:\n{code}");
    assert!(
        !code.contains("untranslated"),
        "FP must not be stubbed:\n{code}"
    );
}

#[test]
fn integer_memory_operations_preserve_width_index_and_update() {
    let code = gen(&[
        0x9421_fff8, // stwu r1,-8(r1)
        0x9861_0001, // stb r3,1(r1)
        0xa881_0002, // lha r4,2(r1)
        0x7ca1_38ee, // lbzux r5,r1,r7
        0x7c61_396e, // stwux r3,r1,r7
        0x8060_0028, // lwz r3,0x28(0)
        0xbf81_0000, // stmw r28,0(r1)
        0x4e80_0020,
    ]);
    assert!(
        code.contains("memory.write_u32(addr, ctx.get_register(1)); ctx.set_register(1, addr);")
    );
    assert!(code.contains("memory.write_u8(addr, ctx.get_register(3) as u8)"));
    assert!(code.contains("memory.read_u16(addr).unwrap_or(0) as i16 as i32 as u32"));
    assert!(code.contains("ctx.get_register(1).wrapping_add(ctx.get_register(7)); ctx.set_register(5, memory.read_u8(addr).unwrap_or(0) as u32); ctx.set_register(1, addr);"));
    assert!(code.contains("ctx.get_register(1).wrapping_add(ctx.get_register(7)); let _ = memory.write_u32(addr, ctx.get_register(3)); ctx.set_register(1, addr);"));
    assert!(code.contains("let addr = 40u32;"));
    assert!(code.contains("for reg in 28u8..32"));
}

#[test]
fn emits_timebase_and_machine_state_register() {
    let code = gen(&[
        0x7c6c_42e6,
        0x7c8d_42e6,
        0x7ca0_00a6,
        0x7cc0_0124,
        0x4e80_0020,
    ]);
    assert!(code.contains("ctx.set_register(3, (ctx.timebase() >> 0) as u32);"));
    assert!(code.contains("ctx.set_register(4, (ctx.timebase() >> 32) as u32);"));
    assert!(code.contains("ctx.set_register(5, ctx.msr);"));
    assert!(code.contains("ctx.msr = ctx.get_register(6);"));
}

#[test]
fn emits_record_forms_for_boot_loops() {
    let code = gen(&[
        0x3463_ffff,
        0x54a3_d97f,
        0x7cc0_30f8,
        0x70e7_000f,
        0x4e80_0020,
    ]);
    assert!(code.contains("ctx.get_register(3).overflowing_add(4294967295u32)"));
    assert!(code.contains(
        "((carry as u32) << 29); ctx.set_register(3, value); ctx.record_integer_result(value);"
    ));
    assert!(code.contains("ctx.get_register(5).rotate_left(27u32) & 0x07FFFFFFu32); ctx.set_register(3, value); ctx.record_integer_result(value);"));
    assert!(
        code.contains("!(ctx.get_register(6) | ctx.get_register(6)); ctx.set_register(0, value);")
    );
    assert!(code.contains("ctx.get_register(7) & 15u32; ctx.set_register(7, value); ctx.record_integer_result(value);"));
}

#[test]
fn emits_unsigned_immediate_and_register_comparisons() {
    let code = gen(&[
        0x2800_ffff, // cmplwi r0,0xffff
        0x2c03_ffff, // cmpwi r3,-1
        0x7c84_2840, // cmplw cr1,r4,r5
        0x4e80_0020,
    ]);
    assert!(code.contains("let rb_val = 65535u32 as u32"), "{code}");
    assert!(code.contains("let rb_val = -1i32 as i32"), "{code}");
    assert!(code.contains("let ra_val = ctx.get_register(4) as u32"), "{code}");
    assert!(code.contains("let rb_val = ctx.get_register(5) as u32"), "{code}");
    assert!(code.contains("ctx.set_cr_field(1, cr_field | (ctx.xer >> 31) as u8)"));
}

#[test]
fn emits_powerpc_carry_chains() {
    let code = gen(&[
        0x7d1a_2010, // subfc r8,r26,r4
        0x7cfb_1910, // subfe r7,r27,r3
        0x7ccc_5014, // addc r6,r12,r10
        0x7c0b_4914, // adde r0,r11,r9
        0x7ca5_00d0, // neg r5,r5
        0x7c64_2c15, // addco. r3,r4,r5
        0x4e80_0020,
    ]);
    for expected in [
        "ctx.integer_sum(!ctx.get_register(26), ctx.get_register(4), 1, true, false)",
        "ctx.integer_sum(!ctx.get_register(27), ctx.get_register(3), (ctx.xer >> 29) & 1, true, false)",
        "ctx.integer_sum(ctx.get_register(12), ctx.get_register(10), 0, true, false)",
        "ctx.integer_sum(ctx.get_register(11), ctx.get_register(9), (ctx.xer >> 29) & 1, true, false)",
        "ctx.get_register(5).wrapping_neg()",
        "ctx.integer_sum(ctx.get_register(4), ctx.get_register(5), 0, true, true); ctx.set_register(3, value); ctx.record_integer_result(value);",
    ] {
        assert!(code.contains(expected), "missing {expected}:\n{code}");
    }
}

#[test]
fn test_mulli_translates_to_multiply() {
    // mulli r3,r4,3 ; stw r3,0(r5) ; blr — opcode 7 must be a real multiply.
    // The store consumes r3 so dead-code elimination keeps the multiply.
    let code = gen(&[0x1C64_0003, 0x9065_0000, 0x4E80_0020]);
    assert!(
        code.contains("wrapping_mul"),
        "mulli is a multiply:\n{code}"
    );
    assert!(!code.contains("untranslated"), "no stubs:\n{code}");
}

#[test]
fn test_bctr_dispatches_via_ctr() {
    // bctr (branch to CTR — function pointer / vtable) ; blr.
    let code = gen(&[0x4E80_0420, 0x4E80_0020]);
    assert!(
        code.contains("call_function_by_address(ctx.ctr"),
        "bctr must dispatch through CTR:\n{code}"
    );
}

#[test]
fn test_state_machine_has_loop_and_match() {
    // A backward conditional branch should produce a block state machine.
    // addi r3,r3,1 ; bdnz back ; blr
    let code = gen(&[0x3863_0001, 0x4200_FFFC, 0x4E80_0020]);
    assert!(code.contains("loop {"), "function body is a loop:\n{code}");
    assert!(code.contains("match __blk"), "block dispatch:\n{code}");
}

#[test]
fn test_cntlzw_translates() {
    // cntlzw r0, r3 ; blr — was mistranslated as an add, hanging the boot.
    let code = gen(&[0x7C60_0034, 0x4E80_0020]);
    assert!(
        code.contains("leading_zeros"),
        "cntlzw must use leading_zeros:\n{code}"
    );
    assert!(
        !code.contains("wrapping_add"),
        "cntlzw is not an add:\n{code}"
    );
}

#[test]
fn test_mtctr_sets_ctr() {
    // mtctr r12 ; blr — was a no-op, breaking every bctr/bctrl.
    // 0x7D8903A6 is the real encoding (the SPR field halves are swapped).
    let code = gen(&[0x7D89_03A6, 0x4E80_0020]);
    assert!(
        code.contains("ctx.ctr = ctx.get_register(12)"),
        "mtctr must set CTR:\n{code}"
    );
}

#[test]
fn test_sanitize_identifier() {
    let codegen = CodeGenerator::new();

    assert_eq!(
        codegen.sanitize_identifier("test_function"),
        "test_function"
    );
    assert_eq!(
        codegen.sanitize_identifier("test-function"),
        "test_function"
    );
    assert_eq!(
        codegen.sanitize_identifier("test.function"),
        "test_function"
    );
    assert_eq!(
        codegen.sanitize_identifier("test function"),
        "test_function"
    );
}

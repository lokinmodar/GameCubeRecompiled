use gcrecomp_core::recompiler::{parser::DolFile, pipeline::RecompilationPipeline};

const LOW: u32 = 0x8000_4000;
const HIGH: u32 = 0x8000_5000;
const DATA: u32 = 0x8000_4800;
const BLR: u32 = 0x4e80_0020;
const NOP: u32 = 0x6000_0000;
const CASE_0: u32 = LOW + 36;
const CASE_1: u32 = LOW + 44;

fn branch(from: u32, to: u32, link: bool) -> u32 {
    0x4800_0000 | (to.wrapping_sub(from) & 0x03ff_fffc) | u32::from(link)
}

fn fixture(entry: u32, text: &[(u32, &[u32])], data: &[(u32, &[u32])]) -> Vec<u8> {
    fn field(image: &mut [u8], offset: usize, value: u32) {
        image[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    let mut image = vec![0; 0x100];
    field(&mut image, 0xe0, entry);
    for (sections, first) in [(text, 0), (data, 7)] {
        for (i, &(address, words)) in sections.iter().enumerate() {
            let slot = (first + i) * 4;
            let offset = image.len() as u32;
            field(&mut image, slot, offset);
            field(&mut image, 0x48 + slot, address);
            field(&mut image, 0x90 + slot, (words.len() * 4) as u32);
            image.extend(words.iter().flat_map(|word| word.to_be_bytes()));
        }
    }
    image
}

fn discover(image: &[u8]) -> Vec<(u32, u32, usize)> {
    let dol = DolFile::parse(image, "fixture.dol").unwrap();
    RecompilationPipeline::analyze(&dol)
        .unwrap()
        .0
        .into_iter()
        .map(|function| {
            (
                function.address,
                function.byte_size,
                function.instruction_count,
            )
        })
        .collect()
}

#[test]
fn preserves_shared_compiler_register_transfer_suffixes() {
    let calls = [
        branch(LOW, HIGH, true),
        branch(LOW + 4, HIGH + 4, true),
        branch(LOW + 8, HIGH + 16, true),
        branch(LOW + 12, HIGH + 24, true),
        BLR,
    ];
    let transfers = [
        0x93AB_FFF4, 0x93CB_FFF8, 0x93EB_FFFC, BLR, // stw r29..r31 with r11
        0x83AB_FFF4, 0x83CB_FFF8, 0x83EB_FFFC, BLR, // lwz r29..r31 with r11
    ];
    let image = fixture(LOW, &[(LOW, &calls), (HIGH, &transfers)], &[]);
    assert_eq!(
        discover(&image),
        [
            (LOW, 20, 5),
            (HIGH, 16, 4),
            (HIGH + 4, 12, 3),
            (HIGH + 16, 16, 4),
            (HIGH + 24, 8, 2),
        ]
    );
}

#[test]
fn discovers_call_before_entry() {
    let image = fixture(
        HIGH,
        &[(LOW, &[BLR]), (HIGH, &[branch(HIGH, LOW, true), BLR])],
        &[],
    );
    assert_eq!(discover(&image), [(LOW, 4, 1), (HIGH, 8, 2)]);
}

#[test]
fn discovers_external_exception_stub_with_known_dispatcher() {
    let image = fixture(
        LOW,
        &[
            (LOW, &[branch(LOW, HIGH, true), BLR]),
            (
                HIGH,
                &[
                    BLR,
                    0x9004_0000,
                    0x9024_0004,
                    0x9044_0008,
                    0xbcc4_0018,
                    branch(HIGH + 20, HIGH, false),
                ],
            ),
        ],
        &[],
    );
    assert_eq!(
        discover(&image),
        [(LOW, 8, 2), (HIGH, 4, 1), (HIGH + 4, 20, 5)]
    );
}

#[test]
fn discovers_real_mode_argument_at_a_proven_trampoline_call() {
    const CONFIGURE: u32 = HIGH + 0x20;
    let entry = [0x3C60_8000, 0x3863_5020, branch(LOW + 8, HIGH, true), BLR];
    let trampoline = [
        0x5463_00BE,
        0x7C7A_03A6,
        0x7C60_00A6,
        0x5463_0632,
        0x7C7B_03A6,
        0x4C00_0064,
    ];
    let routine = [0x7C68_02A6, 0x7C7A_03A6, 0x4C00_0064];
    let image = fixture(
        LOW,
        &[(LOW, &entry), (HIGH, &trampoline), (CONFIGURE, &routine)],
        &[],
    );
    assert_eq!(
        discover(&image),
        [(LOW, 16, 4), (HIGH, 24, 6), (CONFIGURE, 12, 3)]
    );

    let bypass = [
        branch(LOW, LOW + 8, false),
        entry[0],
        entry[1],
        branch(LOW + 12, HIGH, true),
        BLR,
    ];
    let image = fixture(
        LOW,
        &[(LOW, &bypass), (HIGH, &trampoline), (CONFIGURE, &routine)],
        &[],
    );
    assert!(!discover(&image).iter().any(|entry| entry.0 == CONFIGURE));
}

#[test]
fn discovers_constant_register_calls() {
    let target = HIGH - 4;
    let destinations = [0, BLR, 0x3821_fffc, BLR];
    for (high, low, spr, call) in [
        (0x3cc0_8000, 0x38c6_4ffc, 0x7cc8_03a6, 0x4e80_0021),
        (0x3cc0_8000, 0x60c6_4ffc, 0x7cc9_03a6, 0x4e80_0421),
    ] {
        let caller = [high, low, spr, call, BLR];
        let image = fixture(LOW, &[(LOW, &caller), (target - 8, &destinations)], &[]);
        assert_eq!(discover(&image), [(LOW, 20, 5), (target, 8, 2)]);
    }
}

#[test]
fn rejects_unproven_register_calls() {
    let high = 0x3cc0_8000;
    let low = 0x38c6_5000;
    let mtlr = 0x7cc8_03a6;
    let blrl = 0x4e80_0021;
    for caller in [
        [NOP, high, 0x38a6_5000, mtlr, blrl, BLR],
        [branch(LOW, LOW + 8, false), high, low, mtlr, blrl, BLR],
        [NOP, high, 0x38c6_4800, mtlr, blrl, BLR],
    ] {
        let image = fixture(LOW, &[(LOW, &caller), (HIGH, &[BLR])], &[(DATA, &[BLR])]);
        let entries: Vec<_> = discover(&image).into_iter().map(|f| f.0).collect();
        assert_eq!(entries, [LOW]);
    }

    let middle = LOW + 0x104;
    let caller = [
        0x38e0_0000, // li r7, 0
        0x3cc0_8000, // lis r6, 0x8000
        0x38c6_4104, // addi r6, r6, 0x4104
        0x7cc9_03a6, // mtctr r6
        0x4e80_0421, // bctrl
        BLR,
    ];
    let skipped_high = [0x3ce0_8000, 0x38e7_5000, 0x7ce9_03a6, 0x4e80_0421, BLR];
    let image = fixture(
        LOW,
        &[(LOW, &caller), (middle - 4, &skipped_high), (HIGH, &[BLR])],
        &[],
    );
    assert_eq!(discover(&image), [(LOW, 24, 6), (middle, 16, 4)]);
}

fn switch_words() -> [u32; 13] {
    [
        0x2803_0001, // cmplwi r3, 1
        0x4181_001c, // bgt default
        0x3c80_8000, // lis r4, 0x8000
        0x5465_103a, // slwi r5, r3, 2
        0x3884_4800, // addi r4, r4, 0x4800
        0x7cc4_282e, // lwzx r6, r4, r5
        0x7cc9_03a6, // mtctr r6
        0x4e80_0420, // bctr
        branch(LOW + 32, LOW + 48, false),
        0x3860_000a, // case 0: li r3, 10
        BLR,
        0x3860_0014, // case 1: li r3, 20; falls through into the epilogue
        BLR,
    ]
}

#[test]
fn bounded_switch_discovers_local_cases() {
    let mut words = switch_words();
    for _ in 0..2 {
        let image = fixture(LOW, &[(LOW, &words)], &[(DATA, &[CASE_0, CASE_1])]);
        assert_eq!(discover(&image), [(LOW, 52, 13)]);
        words.swap(3, 4);
    }
}

#[test]
fn bounded_switch_with_conditional_return() {
    let first = switch_words();
    let words = [
        first[0],
        0x4d81_0020, // bgtlr
        first[2],
        first[3],
        first[4],
        first[5],
        first[6],
        first[7],
        0x3860_000a,
        BLR,
        0x3860_0014,
        BLR,
    ];
    let image = fixture(LOW, &[(LOW, &words)], &[(DATA, &[LOW + 32, LOW + 40])]);
    assert_eq!(discover(&image), [(LOW, 48, 12)]);
}

#[test]
fn bounded_switch_checks_scheduled_effects() {
    for (scheduled, recovered) in [
        (0x8881_0000, true),  // lbz r4, 0(r1)
        (0x9861_0000, true),  // stb r3, 0(r1)
        (0x9081_0004, true),  // stw r4, 4(r1)
        (0x7c84_2a14, true),  // add r4, r4, r5
        (0x7c84_2a15, false), // add. overwrites CR0
        (0xfc01_1000, false), // fcmpu cr0, f1, f2 overwrites CR0
        (0x8861_0000, false), // lbz overwrites the index
        (0x9083_0004, true),  // stw reads the index as a base
        (0x9483_0004, false), // stwu also updates the index
    ] {
        let mut words = switch_words().to_vec();
        words.insert(1, scheduled);
        let image = fixture(LOW, &[(LOW, &words)], &[(DATA, &[CASE_0 + 4, CASE_1 + 4])]);
        assert_eq!(
            discover(&image),
            [(LOW, 56, if recovered { 14 } else { 11 })]
        );
    }
}

#[test]
fn bounded_switch_proves_base_across_blocks() {
    let words = [
        0x4182_0010, // conditional path to the second definition
        0x3dc0_8000, // lis r14, 0x8000
        0x39ce_4800, // addi r14, r14, 0x4800
        branch(LOW + 12, LOW + 24, false),
        0x3dc0_8000, // same base on the second path
        0x39ce_4800,
        0x2803_0001, // dispatch block
        0x4181_0024, // bgt default
        0x5465_103a, // slwi r5, r3, 2
        0x7cce_282e, // lwzx r6, r14, r5
        0x7cc9_03a6,
        0x4e80_0420,
        NOP, // case 0 can loop back to the same dispatch
        branch(LOW + 52, LOW + 24, false),
        0x3860_0014,
        BLR,
        BLR,
    ];
    let table = [LOW + 48, LOW + 56, LOW + 48, LOW + 56];
    for (modified, recovered) in [
        (words, true),
        (
            {
                let mut changed = words;
                changed[5] = 0x39ce_4808; // valid and identical targets, conflicting address
                changed
            },
            false,
        ),
        (
            {
                let mut changed = words;
                changed[5] = 0x81c1_0000; // lwz r14, 0(r1) makes the base unknown
                changed
            },
            false,
        ),
        (
            {
                let mut changed = words;
                changed[12] = 0x39ce_0008; // a newly recovered case invalidates the original proof
                changed
            },
            false,
        ),
    ] {
        let image = fixture(LOW, &[(LOW, &modified)], &[(DATA, &table)]);
        assert_eq!(
            discover(&image),
            [(LOW, 68, if recovered { 17 } else { 13 })]
        );
    }
}

#[test]
fn bounded_switch_allows_scheduled_guard_and_separate_base_register() {
    let mut words = switch_words();
    words[4] = 0x38a4_4800; // addi r5, r4, 0x4800
    words[3] = 0x5463_103a; // slwi r3, r3, 2
    words[5] = 0x7cc5_182e; // lwzx r6, r5, r3
    let mut words = words.to_vec();
    words.insert(1, 0x7cc8_3378); // mr r8, r6
    words.insert(2, 0x9101_0004); // stw r8, 4(r1)
    let image = fixture(LOW, &[(LOW, &words)], &[(DATA, &[CASE_0 + 8, CASE_1 + 8])]);
    assert_eq!(discover(&image), [(LOW, 60, 15)]);
}

#[test]
fn bounded_switch_rejects_truncated_table_foreign_case_and_guard_bypass() {
    let words = switch_words();
    for table in [vec![CASE_0], vec![CASE_0, HIGH]] {
        let image = fixture(
            LOW,
            &[(LOW, &words), (HIGH, &[0x3821_fffc, BLR])],
            &[(DATA, &table)],
        );
        assert_eq!(discover(&image), [(LOW, 52, 10)]);
    }
    let bypass = branch(HIGH, LOW + 8, false);
    let image = fixture(
        LOW,
        &[(LOW, &words), (HIGH, &[bypass])],
        &[(DATA, &[CASE_0, CASE_1])],
    );
    assert_eq!(discover(&image), [(LOW, 52, 10)]);

    let mut changed_index = words.to_vec();
    changed_index.insert(1, 0x3863_0001); // addi r3, r3, 1 after cmplwi
    let image = fixture(
        LOW,
        &[(LOW, &changed_index)],
        &[(DATA, &[CASE_0 + 4, CASE_1 + 4])],
    );
    assert_eq!(discover(&image), [(LOW, 56, 11)]);
}

#[test]
fn bounded_switch_rejects_guard_bypass_from_another_table() {
    let first = switch_words();
    let words = [
        0x2803_0000, // Only one case. Default runs the second bounds check.
        first[1],
        first[2],
        first[3],
        first[4],
        first[5],
        first[6],
        first[7],
        0x2808_0001, // cmplwi r8, 1
        0x4181_002c, // bgt second default
        first[2],
        0x5505_103a, // slwi r5, r8, 2
        0x3884_4804, // Second table starts one word after the first.
        first[5],
        first[6],
        first[7],
        0x3860_000a,
        BLR,
        0x3860_0014,
        BLR,
        0x3860_001e,
        BLR,
    ];
    let image = fixture(
        LOW,
        &[(LOW, &words)],
        &[(DATA, &[LOW + 0x28, LOW + 0x40, LOW + 0x48])],
    );
    let dol = DolFile::parse(&image, "fixture.dol").unwrap();
    let (functions, _) = RecompilationPipeline::analyze(&dol).unwrap();
    assert_eq!(functions.len(), 1);
    assert_eq!(
        functions[0].body_ranges,
        [LOW..LOW + 0x40, LOW + 0x50..LOW + 0x58]
    );
}

#[test]
fn rejects_data_after_return() {
    let target = LOW + 20;
    let words = [branch(LOW, target, true), BLR, 0x8000_4000, 0, BLR, BLR];
    assert_eq!(
        discover(&fixture(LOW, &[(LOW, &words)], &[])),
        [(LOW, 8, 2), (target, 4, 1)]
    );
}

#[test]
fn keeps_multiple_returns_in_one_function() {
    let words = [0x4182_0008, BLR, NOP, BLR];
    assert_eq!(
        discover(&fixture(LOW, &[(LOW, &words)], &[])),
        [(LOW, 16, 4)]
    );
}

#[test]
fn skips_data_between_reachable_blocks() {
    let words = [branch(LOW, LOW + 12, false), 0, BLR, BLR];
    let image = fixture(LOW, &[(LOW, &words)], &[]);
    let dol = DolFile::parse(&image, "fixture.dol").unwrap();
    let (functions, _) = RecompilationPipeline::analyze(&dol).unwrap();
    assert_eq!(functions.len(), 1);
    assert_eq!(functions[0].byte_size, 16);
    assert_eq!(functions[0].instruction_count, 2);
    assert_eq!(functions[0].body_ranges, [LOW..LOW + 4, LOW + 12..LOW + 16]);
}

#[test]
fn keeps_straight_line_body_to_section_end() {
    let image = fixture(LOW, &[(LOW, &[NOP, NOP, NOP])], &[]);
    assert_eq!(discover(&image), [(LOW, 12, 3)]);
}

#[test]
fn discovers_separate_loop_with_a_prologue() {
    let words = [BLR, 0x7c08_02a6, NOP, branch(LOW + 12, LOW + 8, false), 0];
    let image = fixture(LOW, &[(LOW, &words)], &[]);
    assert_eq!(discover(&image), [(LOW, 4, 1), (LOW + 4, 12, 3)]);
}

#[test]
fn discovery_limits_preserve_the_dol_entry() {
    const CHILD: &str = "GCRECOMP_TEST_LIMIT_CHILD";
    if let Some(case) = std::env::var_os(CHILD) {
        let image = fixture(
            HIGH,
            &[
                (LOW, &[BLR]),
                (HIGH - 4, &[0, branch(HIGH, LOW, true), BLR]),
            ],
            &[],
        );
        let size = if case == "words" { 4 } else { 8 };
        assert_eq!(discover(&image), [(HIGH, size, size as usize / 4)]);
        return;
    }
    for (case, functions, words) in [("functions", "1", "100"), ("words", "100", "1")] {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "discovery_limits_preserve_the_dol_entry"])
            .env(CHILD, case)
            .env("GCRECOMP_MAX_FUNCS", functions)
            .env("GCRECOMP_MAX_INSTRS", words)
            .status()
            .unwrap();
        assert!(status.success(), "{case} budget dropped the DOL entry");
    }
}

#[test]
fn constrains_bodies_and_calls_to_text_sections() {
    let words = [
        branch(LOW, DATA, true),
        branch(LOW + 4, DATA + 4, true),
        BLR,
        0,
    ];
    let image = fixture(LOW, &[(LOW, &words), (HIGH, &[0])], &[(DATA, &[BLR])]);
    assert_eq!(discover(&image), [(LOW, 12, 3)]);
}

#[test]
fn analysis_and_native_dispatch_agree() {
    // Environment changes are confined to this subprocess.
    if std::env::var_os("GCRECOMP_TEST_NATIVE_CHILD").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "analysis_and_native_dispatch_agree",
                "--nocapture",
            ])
            .env("GCRECOMP_TEST_NATIVE_CHILD", "1")
            .env_remove("GHIDRA_INSTALL_DIR")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let target = LOW + 12;
    let image = fixture(
        LOW,
        &[(LOW, &[branch(LOW, target, true), BLR, 0, BLR])],
        &[],
    );
    let dol = DolFile::parse(&image, "fixture.dol").unwrap();
    let dir = std::env::temp_dir().join(format!("gcrecomp-discovery-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let output = dir.join("recompiled.rs");
    RecompilationPipeline::recompile(&dol, output.to_str().unwrap()).unwrap();
    let code = std::fs::read_to_string(output).unwrap();
    let entries: Vec<_> = code
        .split_once("pub fn call_function_by_address(")
        .unwrap()
        .1
        .lines()
        .filter_map(|line| line.trim().strip_prefix("0x")?.split_once("u32 =>"))
        .map(|(address, _)| u32::from_str_radix(address, 16).unwrap())
        .collect();
    let analyzed: Vec<_> = discover(&image)
        .into_iter()
        .map(|(address, _, _)| address)
        .collect();
    assert_eq!(entries, analyzed);
    assert_eq!(entries, [LOW, target]);

    let image = fixture(LOW, &[(LOW, &switch_words())], &[(DATA, &[CASE_0, CASE_1])]);
    let dol = DolFile::parse(&image, "fixture-switch.dol").unwrap();
    let output = dir.join("switch.rs");
    RecompilationPipeline::recompile(&dol, output.to_str().unwrap()).unwrap();
    let code = std::fs::read_to_string(output).unwrap();
    assert!(
        code.contains("match ctx.ctr & !3 { 0x80004024u32 => __blk = 3u32, 0x8000402Cu32 => __blk = 4u32, _ => { if let Some(rv) = call_function_by_address(ctx.ctr & !3, ctx, memory)?"),
        "{code}"
    );
}

#[test]
fn discovery_is_repeatable_without_external_inputs() {
    let image = fixture(
        HIGH,
        &[(HIGH, &[branch(HIGH, LOW, true), BLR]), (LOW, &[BLR])],
        &[],
    );
    let first = discover(&image);
    assert_eq!(first, [(LOW, 4, 1), (HIGH, 8, 2)]);
    assert_eq!(discover(&image), first);
}

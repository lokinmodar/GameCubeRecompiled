//! Function discovery within the executable sections of a DOL.

use super::decoder::DecodedInstruction;
use super::ghidra::FunctionInfo;
use super::parser::{DolFile, Section};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

const BLR: u32 = 0x4e80_0020;
const BLRL: u32 = 0x4e80_0021;
const BCTRL: u32 = 0x4e80_0421;
const BCTR: u32 = 0x4e80_0420;
type Constants = [Option<u32>; 32];

pub(super) type LocalJumps = BTreeMap<u32, Vec<u32>>;

pub(super) struct NativeFunction {
    pub info: FunctionInfo,
    pub ranges: Vec<Range<u32>>,
    pub local_jumps: LocalJumps,
}

pub(super) fn discover(dol: &DolFile, instructions: &[DecodedInstruction]) -> Vec<NativeFunction> {
    fn limit(name: &str, default: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(default)
    }

    let max_functions = limit("GCRECOMP_MAX_FUNCS", 2_000_000);
    let mut budget = limit("GCRECOMP_MAX_INSTRS", 20_000_000);
    if max_functions == 0 || budget == 0 {
        return Vec::new();
    }
    let entry = dol.entry_point;
    let mut sorted_sections: Vec<_> = dol.text_sections.iter().collect();
    // Small discovery budgets still need to admit the executable's real entry.
    sorted_sections.sort_by_key(|section| {
        let contains_entry = entry
            .checked_sub(section.address)
            .is_some_and(|offset| (offset as usize) < section.data.len() / 4 * 4);
        (!contains_entry, section.address)
    });
    let mut windows = Vec::new();
    for section in sorted_sections {
        let count = (section.data.len() / 4).min(budget);
        if budget == 0 {
            break;
        }
        if count == 0 || section.address & 3 != 0 {
            continue;
        }
        if let Some(section_end) = section
            .address
            .checked_add((section.data.len() / 4 * 4) as u32)
        {
            let bytes = (count * 4) as u32;
            let mut start = section.address;
            if (section.address..section_end).contains(&entry) && entry & 3 == 0 {
                start = start.max(entry.saturating_add(4).saturating_sub(bytes));
            }
            windows.push(start..start + bytes);
            budget -= count;
        }
    }
    let mut words: HashMap<_, _> = instructions.iter().map(|i| (i.address, i.raw)).collect();
    words.retain(|address, _| windows.iter().any(|section| section.contains(address)));
    let mut starts = BTreeSet::new();
    if words.contains_key(&entry) {
        starts.insert(entry);
    }
    // Calls also identify routines outside the startup path. A DOL usually contains
    // dispatch tables whose targets are not reached by a walk from the entry alone.
    let mut direct_targets = BTreeSet::from([entry]);
    for (&address, &word) in &words {
        if let Some(target) = direct_target(address, word) {
            direct_targets.insert(target);
            // A branch-and-link to the next instruction can be used to read the PC.
            if word >> 26 == 18
                && word & 1 != 0
                && target != address.wrapping_add(4)
                && words.get(&target).is_some_and(|w| plausible(*w))
            {
                starts.insert(target);
            }
        }
    }
    let mut constant_calls = Vec::new();
    for window in &windows {
        for address in (window.start.saturating_add(12)..window.end).step_by(4) {
            if let Some(target) = constant_call_target(address, &words, &direct_targets) {
                if words.get(&target).is_some_and(|w| plausible(*w)) {
                    constant_calls.push((address, target));
                }
            }
        }
    }
    // Other register calls may also enter halfway through materialization.
    // Check against the full set of candidates before promoting any to seeds.
    let register_targets: BTreeSet<_> = constant_calls.iter().map(|&(_, target)| target).collect();
    for (address, target) in constant_calls {
        if register_targets
            .range(address - 8..=address)
            .next()
            .is_none()
        {
            starts.insert(target);
        }
    }
    // External handlers tail-branch into a dispatcher and may only be reached
    // through the SDK's exception table. Register the complete save stub before
    // speculative walks can claim any part of it.
    let exception_stubs: Vec<_> = words
        .iter()
        .filter_map(|(&address, &word)| {
            if word != 0x9004_0000 {
                return None;
            }
            exception_dispatch_target(address, &words, &starts).map(|target| (address, target))
        })
        .collect();
    for (address, target) in exception_stubs {
        starts.extend([address, target]);
    }
    // The SDK enters physical code through a leaf trampoline. Its caller
    // materializes the target as the first argument immediately before `bl`.
    let real_mode_entries: Vec<_> = words
        .iter()
        .filter_map(|(&address, &word)| {
            if word >> 26 != 18 || word & 1 == 0 {
                return None;
            }
            let trampoline = branch_destination(address, word, 26);
            if words.get(&trampoline) != Some(&0x5463_00BE)
                || words.get(&trampoline.wrapping_add(4)) != Some(&0x7C7A_03A6)
                || words.get(&trampoline.wrapping_add(20)) != Some(&0x4C00_0064)
            {
                return None;
            }
            if direct_targets
                .range(address.saturating_sub(4)..=address)
                .next()
                .is_some()
            {
                return None;
            }
            let high = *words.get(&address.checked_sub(8)?)?;
            let low = *words.get(&address.checked_sub(4)?)?;
            if high >> 16 != 0x3C60 || low >> 16 != 0x3863 {
                return None;
            }
            let target = (high << 16).wrapping_add(low as i16 as i32 as u32);
            words
                .get(&target)
                .filter(|&&word| plausible(word))
                .map(|_| target)
        })
        .collect();
    starts.extend(real_mode_entries);
    let mut functions = Vec::new();
    for window in windows {
        let local: Vec<_> = starts.range(window.clone()).copied().collect();
        let mut finder = SectionDiscovery {
            words: &words,
            data_sections: &dol.data_sections,
            direct_targets: &direct_targets,
            starts: &starts,
            claimed: vec![false; ((window.end - window.start) / 4) as usize],
            window,
        };
        for (i, &start) in local.iter().enumerate() {
            if let Some(end) = register_transfer_suffix(start, &words, finder.window.end) {
                finder.accept(
                    start,
                    Walk {
                        words: (start..end).step_by(4).collect(),
                        returned: true,
                        ..Walk::default()
                    },
                    &mut functions,
                );
                continue;
            }
            let end = local.get(i + 1).copied().unwrap_or(finder.window.end);
            finder.accept(start, finder.walk(start, end, false), &mut functions);
        }
        for start in (finder.window.clone()).step_by(4) {
            if finder.claimed(start) || starts.contains(&start) {
                continue;
            }
            let Some(&word) = words.get(&start) else {
                continue;
            };
            let previous = start.checked_sub(4).filter(|a| finder.window.contains(a));
            let after_return =
                previous.is_some_and(|a| finder.claimed(a) && words.get(&a) == Some(&BLR));
            // Typical PowerPC ABI prologue instructions. Neither this pattern nor
            // the previous return alone is enough to accept a candidate.
            let prologue = word == 0x7c08_02a6 || word & 0xffff_8000 == 0x9421_8000;
            if !plausible(word) || (!after_return && !prologue) {
                continue;
            }
            let end = starts
                .range((
                    std::ops::Bound::Excluded(start),
                    std::ops::Bound::Excluded(finder.window.end),
                ))
                .next()
                .copied()
                .unwrap_or(finder.window.end);
            let walk = finder.walk(start, end, true);
            // A prologue plus a reachable return can identify a function even
            // when an indirect exit leaves part of its body unknown.
            let closed_body = !walk.escaped && walk.is_contiguous();
            // A thread entry can only call and loop. Require a prologue,
            // a bounded body and a local backward branch in that case.
            let loop_body = prologue && closed_body && walk.backward_branch;
            if (walk.returned && (prologue || closed_body)) || loop_body {
                finder.accept(start, walk, &mut functions);
            }
        }
    }
    functions.sort_by_key(|function| function.info.address);
    if let Some(position) = functions.iter().position(|f| f.info.address == entry) {
        if position >= max_functions {
            let entry_function = functions.remove(position);
            functions[max_functions - 1] = entry_function;
        }
    }
    functions.truncate(max_functions);
    functions
}

/// Compiler save and restore thunks expose one callable entry per register.
/// All entries run the remaining transfers through r31, then return.
fn register_transfer_suffix(start: u32, words: &HashMap<u32, u32>, limit: u32) -> Option<u32> {
    fn transfer(opcode: u32, register: u32) -> u32 {
        let displacement = (register as i16 - 32) * 4;
        opcode << 26 | register << 21 | 11 << 16 | u32::from(displacement as u16)
    }

    let first = *words.get(&start)?;
    let opcode = first >> 26;
    let register = (first >> 21) & 31;
    if !matches!(opcode, 32 | 36) || register < 14 || first != transfer(opcode, register) {
        return None;
    }
    // The last entries have short bodies. Require a preceding transfer or at
    // least three remaining transfers to distinguish them from ordinary leaves.
    if register > 29 && words.get(&start.checked_sub(4)?) != Some(&transfer(opcode, register - 1)) {
        return None;
    }
    for reg in register..=31 {
        if words.get(&start.checked_add((reg - register) * 4)?) != Some(&transfer(opcode, reg)) {
            return None;
        }
    }
    let end = start.checked_add((33 - register) * 4)?;
    (end <= limit && *words.get(&(end - 4))? == BLR).then_some(end)
}

fn exception_dispatch_target(
    start: u32,
    words: &HashMap<u32, u32>,
    starts: &BTreeSet<u32>,
) -> Option<u32> {
    let prologue = [0x9004_0000, 0x9024_0004, 0x9044_0008, 0xbcc4_0018];
    if !prologue
        .iter()
        .enumerate()
        .all(|(index, word)| words.get(&start.wrapping_add(index as u32 * 4)) == Some(word))
    {
        return None;
    }
    for i in 4..32 {
        let address = start.wrapping_add(i * 4);
        match words.get(&address).copied() {
            Some(word) if word >> 26 == 18 && word & 1 == 0 => {
                let target = branch_destination(address, word, 26);
                let abi_prologue = words.get(&target) == Some(&0x7c08_02a6)
                    && words.get(&target.wrapping_add(4)) == Some(&0x9001_0004);
                return (starts.contains(&target) || abi_prologue).then_some(target);
            }
            Some(word) if plausible(word) && !matches!(word >> 26, 16..=19) => (),
            _ => return None,
        }
    }
    None
}

fn plausible(word: u32) -> bool {
    // Exclude reserved/foreign primary opcodes as speculative code evidence.
    // Committed paths may still contain instructions this project cannot lower.
    !matches!(word >> 26, 0 | 1 | 2 | 5 | 6 | 9 | 22 | 30 | 58 | 62)
}

fn branch_destination(address: u32, word: u32, width: u32) -> u32 {
    let shift = 32 - width;
    let mask = ((1u32 << width) - 1) & !3;
    let displacement = ((((word & mask) << shift) as i32) >> shift) as u32;
    if word & 2 == 0 {
        address.wrapping_add(displacement)
    } else {
        displacement
    }
}

fn direct_target(address: u32, word: u32) -> Option<u32> {
    match word >> 26 {
        18 => Some(branch_destination(address, word, 26)),
        16 => Some(branch_destination(address, word, 16)),
        _ => None,
    }
}

fn static_flow(address: u32, word: u32) -> (bool, Option<u32>) {
    let unconditional = (word >> 21) & 0x14 == 0x14;
    let linked = word & 1 != 0;
    match word >> 26 {
        18 if !linked => (false, direct_target(address, word)),
        16 if !linked => (!unconditional, direct_target(address, word)),
        19 if !linked => match (word >> 1) & 0x3ff {
            50 => (false, None), // rfi
            16 | 528 => (!unconditional, None),
            _ => (true, None),
        },
        _ => (true, None),
    }
}

/// GPR writes for instructions known to leave CR0 alone.
fn cr0_preserving_writes(word: u32) -> Option<u32> {
    let opcode = word >> 26;
    let extended = (word >> 1) & 0x3ff;
    if matches!(opcode, 28 | 29 | 59 | 63)
        || word & 1 != 0
            && (matches!(opcode, 20 | 21 | 23)
                || opcode == 31
                    && matches!(
                        extended,
                        8 | 11
                            | 24
                            | 26
                            | 28
                            | 40
                            | 75
                            | 104
                            | 136
                            | 202
                            | 235
                            | 266
                            | 284
                            | 316
                            | 444
                            | 459
                            | 491
                            | 536
                            | 792
                            | 824
                            | 922
                            | 954
                    ))
    {
        return None;
    }
    register_writes(word)
}

/// Known GPR effects. Unknown instructions invalidate propagated constants.
fn register_writes(word: u32) -> Option<u32> {
    let rt = 1 << ((word >> 21) & 31);
    let ra = 1 << ((word >> 16) & 31);
    let writes = match word >> 26 {
        7 | 8 | 14 | 15 | 32 | 34 | 40 | 42 => rt, // integer immediates and loads
        33 | 35 | 41 | 43 => rt | ra,              // load with update
        36 | 38 | 44 | 47 | 48 | 50 | 52 | 54 => 0, // stores and FP loads
        37 | 39 | 45 | 49 | 51 | 53 | 55 => ra,    // update forms
        20 | 21 | 23..=29 => ra,                   // rotates and logical immediates
        46 => u32::MAX << ((word >> 21) & 31),     // lmw
        59 | 63 => 0,                              // floating-point operations
        31 => match (word >> 1) & 0x3ff {
            23 | 87 | 279 | 343 | 339 => rt, // indexed loads, mfspr
            55 | 119 | 311 | 375 => rt | ra, // indexed loads with update
            8 | 11 | 40 | 75 | 104 | 136 | 202 | 235 | 266 | 459 | 491 => rt, // arithmetic
            24 | 26 | 28 | 284 | 316 | 444 | 536 | 792 | 824 | 922 | 954 => ra, // logical, shifts, extends
            151 | 215 | 407 | 467 => 0, // indexed stores, mtspr
            183 | 247 | 439 => ra,      // indexed stores with update
            _ => return None,
        },
        _ => return None,
    };
    Some(writes)
}

fn propagate_constants(word: u32, registers: &mut Constants) {
    let rt = ((word >> 21) & 31) as usize;
    let ra = ((word >> 16) & 31) as usize;
    match word >> 26 {
        14 | 15 => {
            let base = if ra == 0 { Some(0) } else { registers[ra] };
            let immediate = word as i16 as i32 as u32;
            let value = if word >> 26 == 15 {
                immediate << 16
            } else {
                immediate
            };
            registers[rt] = base.map(|base| base.wrapping_add(value));
        }
        24 | 25 => {
            let shift = if word >> 26 == 24 { 0 } else { 16 };
            registers[ra] = registers[rt].map(|value| value | (u32::from(word as u16) << shift));
        }
        31 if word & 0x7ff == (444 << 1) => {
            let rb = ((word >> 11) & 31) as usize;
            registers[ra] = registers[rt]
                .zip(registers[rb])
                .map(|(left, right)| left | right);
        }
        // Compare/branch instructions leave GPRs alone. Calls use the PowerPC
        // ABI: r14–r31 are nonvolatile. Conservatively forget r0–r13 on calls.
        10 | 11 => {}
        16 | 18 | 19 if word & 1 != 0 => registers[..14].fill(None),
        16 | 18 => {}
        19 if matches!((word >> 1) & 0x3ff, 16 | 50 | 528) => {}
        31 if matches!((word >> 1) & 0x3ff, 0 | 32) => {} // cmpw, cmplw
        _ => {
            let writes = register_writes(word).unwrap_or(u32::MAX);
            for (register, value) in registers.iter_mut().enumerate() {
                if writes & (1 << register) != 0 {
                    *value = None;
                }
            }
        }
    }
}

fn constant_call_target(
    address: u32,
    words: &HashMap<u32, u32>,
    direct_targets: &BTreeSet<u32>,
) -> Option<u32> {
    let spr_write = match *words.get(&address)? {
        BLRL => 0x7c08_03a6,  // mtlr
        BCTRL => 0x7c09_03a6, // mtctr
        _ => return None,
    };
    let write = *words.get(&(address - 4))?;
    let register = write & (31 << 21);
    let source = register >> 5;
    if register == 0 || write & !(31 << 21) != spr_write {
        return None;
    }
    // A branch into the middle can bypass materializing the address.
    if direct_targets.range(address - 8..=address).next().is_some() {
        return None;
    }
    let high = *words.get(&(address - 12))?;
    if high & 0xffff_0000 != 0x3c00_0000 | register {
        return None; // lis rN, high
    }
    let low = *words.get(&(address - 8))?;
    let high = high << 16;
    let low_value = low as u16;
    match low & 0xffff_0000 {
        op if op == 0x3800_0000 | register | source => {
            Some(high.wrapping_add(low_value as i16 as i32 as u32) & !3)
        }
        op if op == 0x6000_0000 | register | source => Some((high | u32::from(low_value)) & !3),
        _ => None,
    }
}

struct SectionDiscovery<'a> {
    words: &'a HashMap<u32, u32>,
    data_sections: &'a [Section],
    direct_targets: &'a BTreeSet<u32>,
    starts: &'a BTreeSet<u32>,
    window: Range<u32>,
    claimed: Vec<bool>,
}

#[derive(Default)]
struct Walk {
    words: BTreeSet<u32>,
    local_jumps: LocalJumps,
    switch_guards: BTreeMap<u32, u32>,
    pending_switches: BTreeMap<u32, (u32, usize, usize)>,
    returned: bool,
    escaped: bool,
    backward_branch: bool,
}

impl Walk {
    fn is_contiguous(&self) -> bool {
        self.words
            .first()
            .zip(self.words.last())
            .is_some_and(|(start, end)| ((end - start) / 4) as usize + 1 == self.words.len())
    }
}

impl SectionDiscovery<'_> {
    fn claimed(&self, address: u32) -> bool {
        self.claimed[((address - self.window.start) / 4) as usize]
    }

    /// Absolute-address switch emitted as an unsigned bounds check followed by
    /// base materialization, index scaling and an indexed load into CTR.
    fn inline_switch(&self, address: u32, start: u32) -> Option<(u32, usize, u32)> {
        let branch = address.checked_sub(24)?;
        let high = *self.words.get(&address.checked_sub(20)?)?;
        let high_reg = (high >> 21) & 31;
        if high & 0xfc1f_0000 != 0x3c00_0000 || high_reg == 0 {
            return None; // lis rHigh, high
        }
        let first = *self.words.get(&(address - 16))?;
        let second = *self.words.get(&(address - 12))?;
        let scale_first = first >> 26 == 21;
        let (scale, low) = if scale_first {
            (first, second)
        } else {
            (second, first)
        };
        let index = (scale >> 21) & 31;
        let offset = (scale >> 16) & 31;
        let base = (low >> 21) & 31;
        if scale & 0xfc00_ffff != 0x5400_103a
            || high_reg == index
            || base == 0
            || offset == base
            || (scale_first && offset == high_reg)
            || (!scale_first && base == index)
            || low & 0xfc1f_0000 != (0x3800_0000 | high_reg << 16)
        {
            return None; // slwi rOffset, rIndex, 2; addi rBase, rHigh, low
        }
        self.switch_base_register(address, offset)
            .filter(|&register| register == base)?;
        let (guard, count) = self.switch_guard(branch, address, start, index)?;
        let table = (high << 16).wrapping_add(low as i16 as i32 as u32);
        Some((guard, count, table))
    }

    fn out_of_line_switch(&self, address: u32, start: u32) -> Option<(u32, usize, usize)> {
        let branch = address.checked_sub(16)?;
        let scale = *self.words.get(&(address - 12))?;
        if scale & 0xfc00_ffff != 0x5400_103a {
            return None;
        }
        let (guard, count) = self.switch_guard(branch, address, start, (scale >> 21) & 31)?;
        let base = self.switch_base_register(address, (scale >> 16) & 31)? as usize;
        Some((guard, count, base))
    }

    fn switch_base_register(&self, address: u32, offset: u32) -> Option<u32> {
        let load = *self.words.get(&address.checked_sub(8)?)?;
        let ra = (load >> 16) & 31;
        let rb = (load >> 11) & 31;
        let target = load & (31 << 21);
        if load & 0xfc00_07ff != 0x7c00_002e
            || ra == 0
            || ra == rb
            || self.words.get(&(address - 4)) != Some(&(0x7c09_03a6 | target))
        {
            return None;
        }
        if rb == offset && ra != offset {
            Some(ra)
        } else if ra == offset && rb != 0 {
            Some(rb)
        } else {
            None
        }
    }

    fn switch_guard(
        &self,
        branch_address: u32,
        address: u32,
        start: u32,
        index: u32,
    ) -> Option<(u32, usize)> {
        let branch = *self.words.get(&branch_address)?;
        // The out-of-range path can go to a forward default block or return via LR.
        let forward_default = branch & 0xffff_0003 == 0x4181_0000
            && branch_destination(branch_address, branch, 16) > address;
        if !forward_default && branch != 0x4d81_0020 {
            return None;
        }
        let (guard, count) = self.switch_bound(branch_address, start, index)?;
        if self
            .direct_targets
            .range(guard + 4..=address)
            .next()
            .is_some()
            || self.starts.range(guard + 4..=address).next().is_some()
            || count > 1024
        {
            return None;
        }
        Some((guard, count))
    }

    fn table_targets(
        &self,
        table: u32,
        count: usize,
        guard: u32,
        address: u32,
        body: Range<u32>,
    ) -> Option<Vec<u32>> {
        if table & 3 != 0 {
            return None;
        }
        let bytes = self.data_sections.iter().find_map(|section| {
            let offset = table.checked_sub(section.address)? as usize;
            section.data.get(offset..offset.checked_add(count * 4)?)
        })?;
        let mut targets = Vec::with_capacity(count);
        for chunk in bytes.chunks_exact(4) {
            let target = u32::from_be_bytes(chunk.try_into().ok()?);
            if !body.contains(&target)
                || (guard + 4..=address).contains(&target)
                || (target != body.start && self.starts.contains(&target))
                || !self.words.get(&target).is_some_and(|&word| plausible(word))
            {
                return None;
            }
            targets.push(target);
        }
        targets.sort_unstable();
        targets.dedup();
        Some(targets)
    }

    fn switch_bound(&self, branch: u32, start: u32, index: u32) -> Option<(u32, usize)> {
        // The compiler may schedule a few prologue stores or register moves
        // between cmplwi and bgt. Stop at any instruction we cannot prove
        // preserves both CR0 and the unscaled index.
        for address in (start.max(branch.saturating_sub(64))..branch)
            .step_by(4)
            .rev()
        {
            let word = *self.words.get(&address)?;
            if word & 0xffff_0000 == 0x2800_0000 | index << 16 {
                return Some((address, (word & 0xffff) as usize + 1));
            }
            if cr0_preserving_writes(word)? & (1 << index) != 0 {
                return None;
            }
        }
        None
    }

    fn walk(&self, start: u32, end: u32, speculative: bool) -> Walk {
        let mut excluded = BTreeSet::new();
        let mut resolved = BTreeMap::<u32, Vec<u32>>::new();
        loop {
            let walk = self.walk_from(start, end, speculative, &excluded, &resolved);
            let targets: BTreeSet<_> = walk.local_jumps.values().flatten().copied().collect();
            let previous = excluded.len();
            for (&branch, &guard) in &walk.switch_guards {
                if targets.range(guard + 4..=branch).next().is_some() {
                    excluded.insert(branch);
                }
            }
            if excluded.len() != previous {
                continue;
            }
            if walk.pending_switches.is_empty() {
                return walk;
            }
            let candidates = self.resolve_switch_bases(&walk, start, end, speculative);
            for (&address, expected) in &resolved {
                if walk.pending_switches.contains_key(&address)
                    && candidates.get(&address) != Some(expected)
                {
                    // New case edges can change the inherited address.
                    excluded.insert(address);
                }
            }
            if excluded.len() != previous {
                resolved.retain(|address, _| !excluded.contains(address));
                continue;
            }
            if resolved == candidates {
                return walk;
            }
            resolved = candidates;
        }
    }

    fn walk_from(
        &self,
        start: u32,
        end: u32,
        speculative: bool,
        excluded_switches: &BTreeSet<u32>,
        resolved_switches: &BTreeMap<u32, Vec<u32>>,
    ) -> Walk {
        let mut walk = Walk::default();
        let mut pending = vec![start];
        while let Some(mut address) = pending.pop() {
            loop {
                if walk.words.contains(&address) {
                    break;
                }
                if !(start..end).contains(&address)
                    || (address != start && self.starts.contains(&address))
                    || (speculative && self.claimed(address))
                {
                    walk.escaped = true;
                    break;
                }
                let Some(&word) = self.words.get(&address) else {
                    walk.escaped = true;
                    break;
                };
                if speculative && !plausible(word) {
                    walk.escaped = true;
                    break;
                }
                walk.words.insert(address);
                walk.returned |= word & 0xfc00_07ff == 0x4c00_0020;
                let (fall_through, direct) = static_flow(address, word);
                if let Some(target) = direct {
                    walk.backward_branch |= (start..address).contains(&target);
                    pending.push(target);
                }
                if word == BCTR && !excluded_switches.contains(&address) {
                    let inline =
                        self.inline_switch(address, start)
                            .and_then(|(guard, count, table)| {
                                self.table_targets(table, count, guard, address, start..end)
                                    .filter(|targets| {
                                        !speculative
                                            || targets.iter().all(|&target| !self.claimed(target))
                                    })
                                    .map(|targets| (guard, targets))
                            });
                    let switch = inline.or_else(|| {
                        let (guard, count, base) = self.out_of_line_switch(address, start)?;
                        walk.pending_switches.insert(address, (guard, count, base));
                        resolved_switches
                            .get(&address)
                            .cloned()
                            .map(|targets| (guard, targets))
                    });
                    if let Some((guard, targets)) = switch {
                        walk.backward_branch |= targets.iter().any(|t| *t < address);
                        pending.extend(&targets);
                        walk.local_jumps.insert(address, targets);
                        walk.switch_guards.insert(address, guard);
                    }
                }
                if !fall_through {
                    break;
                }
                address += 4;
            }
        }
        walk
    }

    fn resolve_switch_bases(
        &self,
        walk: &Walk,
        start: u32,
        end: u32,
        speculative: bool,
    ) -> LocalJumps {
        // Table targets can rejoin the dispatch. Merge to a fixed point before
        // reading any base, including when validating newly discovered edges.
        let mut inputs = HashMap::from([(start, [None; 32])]);
        let mut pending = vec![start];
        while let Some(address) = pending.pop() {
            let mut output = inputs[&address];
            let word = self.words[&address];
            propagate_constants(word, &mut output);
            let (fall_through, direct) = static_flow(address, word);
            let local = walk
                .local_jumps
                .get(&address)
                .into_iter()
                .flatten()
                .copied();
            for successor in fall_through
                .then_some(address + 4)
                .into_iter()
                .chain(direct)
                .chain(local)
            {
                if !walk.words.contains(&successor) {
                    continue;
                }
                match inputs.entry(successor) {
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(output);
                        pending.push(successor);
                    }
                    std::collections::hash_map::Entry::Occupied(mut slot) => {
                        let mut changed = false;
                        for (value, incoming) in slot.get_mut().iter_mut().zip(output) {
                            if value.is_some() && *value != incoming {
                                *value = None;
                                changed = true;
                            }
                        }
                        if changed {
                            pending.push(successor);
                        }
                    }
                }
            }
        }
        walk.pending_switches
            .iter()
            .filter_map(|(&address, &(guard, count, base))| {
                let table = inputs.get(&(address - 8))?[base]?;
                let targets = self.table_targets(table, count, guard, address, start..end)?;
                (!speculative || targets.iter().all(|&target| !self.claimed(target)))
                    .then_some((address, targets))
            })
            .collect()
    }

    fn accept(&mut self, start: u32, walk: Walk, functions: &mut Vec<NativeFunction>) {
        let Some(&last) = walk.words.last() else {
            return;
        };
        self.claimed[((start - self.window.start) / 4) as usize
            ..=((last - self.window.start) / 4) as usize]
            .fill(true);
        let mut ranges: Vec<Range<u32>> = Vec::new();
        for address in walk.words {
            match ranges.last_mut() {
                Some(range) if range.end == address => range.end += 4,
                _ => ranges.push(address..address + 4),
            }
        }
        functions.push(NativeFunction {
            info: FunctionInfo {
                address: start,
                name: format!("sub_{start:08x}"),
                size: last + 4 - start,
                body_ranges: None,
                calling_convention: "default".to_string(),
                parameters: vec![],
                return_type: None,
                local_variables: vec![],
                basic_blocks: vec![],
            },
            ranges,
            local_jumps: walk.local_jumps,
        });
    }
}

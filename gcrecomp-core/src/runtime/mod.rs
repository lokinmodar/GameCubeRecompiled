mod audio;
pub mod calling;
pub mod context;
mod di;
mod dsp;
mod exi;
pub mod gx;
pub mod memory;
pub mod sdk;
mod video;

use context::CpuContext;
use memory::MemoryManager;
use std::sync::atomic::{AtomicBool, Ordering};

type GuestDispatch = fn(u32, &mut CpuContext, &mut MemoryManager) -> anyhow::Result<Option<u32>>;

#[derive(Debug, thiserror::Error)]
#[error("Guest resumed at {0:#010x} outside an active translated frame")]
pub struct ResumeAt(pub u32);

/// Extract a translated continuation without losing ordinary execution errors.
pub fn guest_resume_address(error: &anyhow::Error) -> Option<u32> {
    error.downcast_ref::<ResumeAt>().map(|resume| resume.0)
}

pub fn resume_guest_block(
    error: anyhow::Error,
    blocks: &[u32],
    previous_stack: u32,
    restored_stack: u32,
) -> anyhow::Result<u32> {
    if previous_stack != restored_stack {
        return Err(error);
    }
    guest_resume_address(&error)
        .and_then(|pc| blocks.binary_search(&pc).ok())
        .map(|block| block as u32)
        .ok_or(error)
}

/// Run a guest until it returns or its execution budget is exhausted. An rfi
/// that leaves the host call stack may start or resume another guest thread.
pub fn run_guest(
    entry: u32,
    ctx: &mut CpuContext,
    memory: &mut MemoryManager,
    dispatch: GuestDispatch,
) -> anyhow::Result<Option<u32>> {
    let mut address = entry;
    let mut detached = false;
    loop {
        let owner = ctx.resume_owner(address);
        match dispatch(owner, ctx, memory) {
            Err(error) => match guest_resume_address(&error) {
                Some(destination) => {
                    log::debug!("Guest context switch to {destination:#010x}");
                    address = destination;
                    detached = true;
                }
                None => return Err(error),
            },
            Ok(Some(_)) if detached && ctx.lr & !3 != 0 => address = ctx.lr & !3,
            Ok(None) if detached => anyhow::bail!("No translated guest context at {address:#010x}"),
            result => return result,
        }
    }
}

/// Consume an exception return only when this frame owns its destination.
pub fn finish_guest_call(
    result: anyhow::Result<Option<u32>>,
    continuation: u32,
    previous_stack: u32,
    restored_stack: u32,
) -> anyhow::Result<Option<u32>> {
    match result {
        Err(error)
            if previous_stack == restored_stack
                && guest_resume_address(&error) == Some(continuation) =>
        {
            Ok(None)
        }
        result => result,
    }
}

/// Poll a device boundary between translated blocks.
pub fn poll_guest_interrupt(
    owner: u32,
    pc: u32,
    ctx: &mut CpuContext,
    memory: &mut MemoryManager,
    dispatch: GuestDispatch,
) -> anyhow::Result<()> {
    let raised = memory.external_interrupt_pending(ctx.elapsed())?;
    if !raised || ctx.msr & 0x8000 == 0 {
        return Ok(());
    }
    ctx.remember_continuation(pc, owner);
    let stack = ctx.get_register(1);
    let result = sdk::interrupt::dispatch_external(pc, ctx, memory, dispatch);
    if let Err(error) = &result {
        if let Some(resume) = error.downcast_ref::<ResumeAt>() {
            log::debug!(
                "External interrupt at {pc:#010x} returned to {:#010x}",
                resume.0
            );
        }
    }
    finish_guest_call(result, pc, stack, ctx.get_register(1))?;
    Ok(())
}

/// Wall-clock "stop" flag for recompiled code. The recompiled entry may spin on
/// hardware/SDK state we don't fully emulate; a watchdog thread sets this after a
/// deadline so a host call into recompiled code always returns in bounded time.
static STOP: AtomicBool = AtomicBool::new(false);

/// Checked (cheaply) by generated code at every function entry and inside loops.
/// Returns true once the deadline has passed, making all functions bail fast.
#[inline]
pub fn out_of_budget() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// Arm the watchdog: allow recompiled code `secs` of wall-clock time, then stop it.
pub fn arm_watchdog(secs: u64) {
    STOP.store(false, Ordering::Relaxed);
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(secs));
        STOP.store(true, Ordering::Relaxed);
    });
}

// --- Optional function-call trace (for debugging where boot diverges) ---
use std::sync::atomic::AtomicU64;
static TRACE: AtomicBool = AtomicBool::new(false);
static TRACE_N: AtomicU64 = AtomicU64::new(0);

/// Enable the call trace (logs the first few thousand function entries).
pub fn enable_trace() {
    TRACE.store(true, Ordering::Relaxed);
}

/// Called at the top of every generated function. No-op unless tracing is on.
#[inline]
pub fn trace_call(addr: u32) {
    if !TRACE.load(Ordering::Relaxed) {
        return;
    }
    let n = TRACE_N.fetch_add(1, Ordering::Relaxed);
    if n < 5000 {
        log::info!("TRACE[{n}] enter 0x{addr:08X}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exception_resume_resolves_earlier_block_or_preserves_error() {
        let blocks = [0x8000_4000, 0x8000_4004, 0x8000_400c];
        assert_eq!(
            resume_guest_block(ResumeAt(0x8000_4004).into(), &blocks, 123, 123).unwrap(),
            1
        );
        let missed =
            resume_guest_block(ResumeAt(0x8000_4010).into(), &blocks, 123, 123).unwrap_err();
        assert_eq!(guest_resume_address(&missed), Some(0x8000_4010));
        let failed =
            resume_guest_block(anyhow::anyhow!("device error"), &blocks, 123, 123).unwrap_err();
        assert_eq!(failed.to_string(), "device error");
        let other_thread =
            finish_guest_call(Err(ResumeAt(0x8000_4004).into()), 0x8000_4004, 123, 456)
                .unwrap_err();
        assert!(resume_guest_block(other_thread, &blocks, 123, 456).is_err());
    }

    #[test]
    fn scheduler_can_enter_another_thread_and_resume_a_saved_block() {
        fn dispatch(
            address: u32,
            ctx: &mut CpuContext,
            _: &mut MemoryManager,
        ) -> anyhow::Result<Option<u32>> {
            match address {
                0x8000_4000 => match ctx.take_resume_block(&[0x8000_4000, 0x8000_4004], address) {
                    0 => {
                        ctx.remember_continuation(0x8000_4004, address);
                        Err(ResumeAt(0x8000_5000).into())
                    }
                    1 => Ok(Some(ctx.get_register(3))),
                    _ => unreachable!(),
                },
                0x8000_5000 => {
                    ctx.set_register(3, 42);
                    Err(ResumeAt(0x8000_4004).into())
                }
                _ => Ok(None),
            }
        }
        let mut ctx = CpuContext::new();
        let mut memory = MemoryManager::new();
        assert_eq!(
            run_guest(0x8000_4000, &mut ctx, &mut memory, dispatch).unwrap(),
            Some(42)
        );
    }
}

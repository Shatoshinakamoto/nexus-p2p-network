//! Foreground-yield scheduling gate for p2p_desktop_core (U16, CCR-1).
//!
//! Status: wired to Tauri `WindowEvent::Focused` in `P2P-AI-Desktop/app/src-tauri/src/main.rs` via
//! `YieldState` (HWOPT-02, CCR-1). Callers can query `background_slot_budget(now_ms, base_slots)` from managed state.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const DEFAULT_YIELD_WINDOW_MS: u64 = 250;

pub struct ForegroundYieldGate {
    focused: AtomicBool,
    last_input_ms: AtomicU64,
    yield_window_ms: u64,
}

impl ForegroundYieldGate {
    pub fn new(yield_window_ms: u64) -> Self {
        Self {
            focused: AtomicBool::new(false),
            last_input_ms: AtomicU64::new(0),
            yield_window_ms: yield_window_ms.max(50),
        }
    }

    pub fn set_window_focused(&self, focused: bool) {
        self.focused.store(focused, Ordering::Release);
    }

    pub fn notify_ui_input(&self, now_ms: u64) {
        self.last_input_ms.store(now_ms, Ordering::Release);
    }

    pub fn background_slot_budget(&self, now_ms: u64, base_slots: usize) -> usize {
        if base_slots == 0 {
            return 0;
        }
        let last = self.last_input_ms.load(Ordering::Acquire);
        if last > 0 && now_ms.saturating_sub(last) <= self.yield_window_ms {
            return 0;
        }
        if self.focused.load(Ordering::Acquire) {
            return 1.min(base_slots);
        }
        base_slots
    }
}

impl Default for ForegroundYieldGate {
    fn default() -> Self {
        Self::new(DEFAULT_YIELD_WINDOW_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u16_foreground_yield_throttles_background_on_focus_and_input() {
        let gate = ForegroundYieldGate::default();
        assert_eq!(gate.background_slot_budget(1_000, 4), 4);
        gate.set_window_focused(true);
        assert_eq!(gate.background_slot_budget(1_000, 4), 1);
        gate.notify_ui_input(1_100);
        assert_eq!(gate.background_slot_budget(1_150, 4), 0);
        gate.set_window_focused(false);
        assert_eq!(gate.background_slot_budget(1_500, 4), 4);
    }
}

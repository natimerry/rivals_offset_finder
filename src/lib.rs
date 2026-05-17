#![allow(non_snake_case)]
#![allow(unsafe_op_in_unsafe_fn)]

use libwinexploit::hooking::pattern::{Pattern, PatternScanOption};
use libwinexploit::runtime::memory::LocalMemory;
use libwinexploit::runtime::pe64_runtime::PE64Runtime;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

static STARTED: AtomicBool = AtomicBool::new(false);

static GWORLD_STORAGE: AtomicU64 = AtomicU64::new(0);
static GNAMES_ADDR: AtomicU64 = AtomicU64::new(0);
static GOBJECTS_STORAGE: AtomicU64 = AtomicU64::new(0);
static MODULE_BASE: AtomicU64 = AtomicU64::new(0);

static GWORLD_VALUE: AtomicU64 = AtomicU64::new(0);
static GOBJECTS_VALUE: AtomicU64 = AtomicU64::new(0);
static FNAME_APPEND_ADDR: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
enum SigKind {
    GWorldStorage,
    GNamesAddress,
    GObjectsStorage,
    FNameAppendAddress,
}

#[derive(Clone, Copy)]
struct Sig {
    pattern: &'static str,
    rip_offset: usize,
    kind: SigKind,
}

const SIGS: &[Sig] = &[
    Sig {
        pattern: "40 53 48 81 EC 80 00 00 00 E8 ? ? ? ? 48 8B 0D ? ? ? ? 48 8D 54 24 ? 48 8B D8 F2 0F 10 41 18 8B 49 20",
        rip_offset: 0x0E,
        kind: SigKind::GWorldStorage,
    },
    Sig {
        pattern: "40 53 48 81 EC 80 00 00 00 E8 ? ? ? ? 48 8B 0D ? ? ? ?",
        rip_offset: 0x0E,
        kind: SigKind::GWorldStorage,
    },
    Sig {
        pattern: "48 83 EC 60 48 83 B9 98 00 00 00 00 48 8B D9 0F 85 ? ? ? ? 48 8B 05 ? ? ? ?",
        rip_offset: 0x15,
        kind: SigKind::GWorldStorage,
    },
    Sig {
        pattern: "48 8B 05 ? ? ? ? 48 33 C4 48 89 85 ? ? ? ? 48 8B F9 0F 28 F2 48 8B 0D ? ? ? ?",
        rip_offset: 0x17,
        kind: SigKind::GWorldStorage,
    },
    Sig {
        pattern: "48 89 44 24 48 48 D1 F9 0F 57 C0 0F 11 44 24 58 89 4C 24 50 48 8D 0D ? ? ? ?",
        rip_offset: 0x14,
        kind: SigKind::GNamesAddress,
    },
    Sig {
        pattern: "48 8D 0D ? ? ? ? E8 ? ? ? ? 83 3D ? ? ? ? FF 0F 85 ? ? ? ? 48 8D 0D ? ? ? ?",
        rip_offset: 0x19,
        kind: SigKind::GNamesAddress,
    },
    Sig {
        pattern: "48 8D 0D ? ? ? ? E9 ? ? ? ?",
        rip_offset: 0x00,
        kind: SigKind::GNamesAddress,
    },
    Sig {
        pattern: "3B 05 ? ? ? ? 7D ? 8B C8 0F B7 D0 48 8B 05 ? ? ? ?",
        rip_offset: 0x0D,
        kind: SigKind::GObjectsStorage,
    },
    Sig {
        pattern: "7D ? 8B C8 0F B7 D0 48 8B 05 ? ? ? ?",
        rip_offset: 0x07,
        kind: SigKind::GObjectsStorage,
    },
    Sig {
        pattern: "7D ? 8B D0 0F B7 C8 48 8B 05 ? ? ? ?",
        rip_offset: 0x07,
        kind: SigKind::GObjectsStorage,
    },
    Sig {
        pattern: "7D ? 8B C8 0F B7 D8 48 8B 05 ? ? ? ?",
        rip_offset: 0x07,
        kind: SigKind::GObjectsStorage,
    },
    Sig {
        // from your IDA listing — masks the two RIP-relative displacements
        pattern: "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 80 3D ?? ?? ?? ?? 00 48 8B F2 8B 59 08 48 8B F9 74 09 4C 8D 05 ?? ?? ?? ?? EB 16",
        rip_offset: 0x00, // match_addr IS the function — no RIP resolve needed
        kind: SigKind::FNameAppendAddress,
    },
];

unsafe fn resolve_rip(instr: u64) -> u64 {
    let disp = std::ptr::read_unaligned((instr + 3) as *const i32);
    instr.wrapping_add(7).wrapping_add(disp as i64 as u64)
}

unsafe fn read_u64(addr: u64) -> u64 {
    if addr == 0 {
        return 0;
    }

    std::ptr::read_volatile(addr as *const u64)
}

fn normalize_pattern(pattern: &str) -> String {
    pattern
        .split_whitespace()
        .map(|x| if x == "?" { "??" } else { x })
        .collect::<Vec<_>>()
        .join(" ")
}

unsafe fn scan_first(
    module: &PE64Runtime<LocalMemory>,
    base: *const u8,
    size: usize,
    pattern_str: &str,
) -> Option<u64> {
    let normalized = normalize_pattern(pattern_str);

    let mut pattern = Pattern::builder().pattern(&normalized).ok()?.build();

    let results = pattern.scan(&module.memory, base, size, PatternScanOption::Begin)?;

    results.first().map(|p| *p as u64)
}

unsafe fn already_resolved(kind: SigKind) -> bool {
    match kind {
        SigKind::GWorldStorage => GWORLD_STORAGE.load(Ordering::SeqCst) != 0,
        SigKind::GNamesAddress => GNAMES_ADDR.load(Ordering::SeqCst) != 0,
        SigKind::GObjectsStorage => GOBJECTS_STORAGE.load(Ordering::SeqCst) != 0,
        SigKind::FNameAppendAddress => FNAME_APPEND_ADDR.load(Ordering::SeqCst) != 0,
    }
}

unsafe fn apply_sig(sig: Sig, match_addr: u64) {
    let instr = match_addr + sig.rip_offset as u64;
    let target = resolve_rip(instr);

    match sig.kind {
        SigKind::GWorldStorage => {
            let _ = GWORLD_STORAGE.compare_exchange(0, target, Ordering::SeqCst, Ordering::SeqCst);
        }
        SigKind::GNamesAddress => {
            let _ = GNAMES_ADDR.compare_exchange(0, target, Ordering::SeqCst, Ordering::SeqCst);
        }
        SigKind::GObjectsStorage => {
            let _ =
                GOBJECTS_STORAGE.compare_exchange(0, target, Ordering::SeqCst, Ordering::SeqCst);
        },
                SigKind::FNameAppendAddress => {
            // match_addr IS the function start, no RIP resolve
            let _ = FNAME_APPEND_ADDR.compare_exchange(0, match_addr, Ordering::SeqCst, Ordering::SeqCst);
        }
    }
}

unsafe fn scan_offsets_once(module: &PE64Runtime<LocalMemory>, base: *const u8, size: usize) {
    for sig in SIGS {
        if already_resolved(sig.kind) {
            continue;
        }

        if let Some(match_addr) = scan_first(module, base, size, sig.pattern) {
            apply_sig(*sig, match_addr);
        }
    }
}

unsafe fn refresh_live_values() {
    let gworld_storage = GWORLD_STORAGE.load(Ordering::SeqCst);
    if gworld_storage != 0 {
        GWORLD_VALUE.store(read_u64(gworld_storage), Ordering::SeqCst);
    }

    let gobjects_storage = GOBJECTS_STORAGE.load(Ordering::SeqCst);
    if gobjects_storage != 0 {
        GOBJECTS_VALUE.store(read_u64(gobjects_storage), Ordering::SeqCst);
    }
}

fn to_rva(addr: u64) -> u64 {
    let base = MODULE_BASE.load(Ordering::SeqCst);
    if addr == 0 || base == 0 || addr < base {
        return 0;
    }

    addr - base
}

unsafe fn scanner_thread() {
    let module = match PE64Runtime::from_current_module() {
        Ok(module) => module,
        Err(_) => return,
    };

    let base = module.module_base as *const u8;
    let size = module.image_size as usize;
    MODULE_BASE.store(module.module_base, Ordering::SeqCst);

    loop {
        scan_offsets_once(&module, base, size);
        refresh_live_values();

        thread::sleep(Duration::from_secs(5));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_start() -> bool {
    if STARTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return true;
    }

    thread::spawn(|| unsafe {
        scanner_thread();
    });

    true
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_gworld_storage() -> u64 {
    to_rva(GWORLD_STORAGE.load(Ordering::SeqCst))
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_gworld() -> u64 {
    GWORLD_VALUE.load(Ordering::SeqCst)
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_gnames() -> u64 {
    to_rva(GNAMES_ADDR.load(Ordering::SeqCst))
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_gobjects_storage() -> u64 {
    to_rva(GOBJECTS_STORAGE.load(Ordering::SeqCst))
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_gobjects() -> u64 {
    GOBJECTS_VALUE.load(Ordering::SeqCst)
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_guobjectarray() -> u64 {
    to_rva(GOBJECTS_STORAGE.load(Ordering::SeqCst))
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_fname_append() -> u64 {
    to_rva(FNAME_APPEND_ADDR.load(Ordering::SeqCst))
}

#[unsafe(no_mangle)]
pub extern "system" fn ue_offsets_ready() -> bool {
    GWORLD_STORAGE.load(Ordering::SeqCst) != 0
        && GNAMES_ADDR.load(Ordering::SeqCst) != 0
        && GOBJECTS_STORAGE.load(Ordering::SeqCst) != 0
                && FNAME_APPEND_ADDR.load(Ordering::SeqCst) != 0
}

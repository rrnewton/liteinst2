//! F2-diag, a do-not-merge diagnostic: both whole states at the two raw control
//! compares in `runner.rs` and at the raw ENTRY xstate compare in
//! `runtime_kernel_native/runner/validate.rs`, one new file per record. Test
//! builds only, gated to three literal-fixture cases; it never prints and
//! ignores every file error, so each check returns exactly what it returned
//! before.
use super::*;
use liteinst::trampoline::{SavedExtendedStateLayout, XstateSemanticEq};
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The isolation role variable (runtime/isolation.rs:16), read process-wide.
const ROLE: &str = "LITEINST_RUNTIME_ISOLATED_CASE_V1";
/// The only three cases that write. Two run `public::consumer`; the third
/// crosses a page. All three trace only literal no-libc ELF fixtures.
const GATED: [&str; 3] = [
    concat!(
        "linux::remote::dynamic::owner::admission::runtime::kernel::native_tests::",
        "runtime_kernel_public_getpid_selected_ordinary_exit_preserves_lineage"
    ),
    concat!(
        "linux::remote::dynamic::owner::admission::runtime::kernel::native_tests::",
        "runtime_kernel_gettid_exit_group_retains_real_terminal"
    ),
    concat!(
        "linux::remote::dynamic::owner::admission::runtime::kernel::native_tests::",
        "runtime_kernel_cross_page_syscall_preserves_exact_fetch"
    ),
];
/// The EFLAGS bits both predicates clear before comparing (runner.rs:501, :548).
const ARITHMETIC: u64 = 1 | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);

/// Process-wide state, set up once: the nonce, one selftest claim per site,
/// and `seq`.
struct Process {
    nonce: u64,
    selftest: [AtomicBool; Site::COUNT],
    seq: AtomicU64,
}
static PROCESS: OnceLock<Process> = OnceLock::new();

/// The three hooked compares.
#[derive(Clone, Copy)]
pub(in super::super) enum Site {
    Unchanged,
    AfterStep,
    KernelEntry,
}
impl Site {
    const COUNT: usize = 3;
    fn name(self) -> &'static str {
        match self {
            Site::Unchanged => "control_unchanged",
            Site::AfterStep => "control_after_step",
            Site::KernelEntry => "kernel_entry_xstate",
        }
    }
}

/// Entry hook: with `F2_DIAG_SELFTEST=1`, one `selftest=1` record per process
/// and site.
pub(in super::super) fn selftest(
    site: Site,
    before: &TaskStateSnapshot,
    after: &TaskStateSnapshot,
) {
    if std::env::var("F2_DIAG_SELFTEST").as_deref() == Ok("1") {
        write_f2_record(site, true, before, after);
    }
}

/// Builds one whole record in memory, then writes it to its own new file with
/// one `write_all`. Writes nothing outside the three gated cases or without
/// `F2_DIAG_DIR`. Every error is ignored; nothing is ever printed.
pub(in super::super) fn write_f2_record(
    site: Site,
    selftest: bool,
    before: &TaskStateSnapshot,
    after: &TaskStateSnapshot,
) {
    let case = std::env::var(ROLE).unwrap_or_default();
    let dir = std::env::var_os("F2_DIAG_DIR").unwrap_or_default();
    if !GATED.contains(&case.as_str()) || dir.is_empty() {
        return;
    }
    let process = PROCESS.get_or_init(|| {
        let _ = std::fs::create_dir_all(&dir);
        Process {
            nonce: nonce(),
            selftest: std::array::from_fn(|_| AtomicBool::new(false)),
            seq: AtomicU64::new(0),
        }
    });
    if selftest && process.selftest[site as usize].swap(true, Ordering::Relaxed) {
        return;
    }
    // Drawn before the record is built: a lost write leaves a gap in `seq`.
    let seq = process.seq.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nonce = process.nonce;
    let tag = format!("{pid}.{nonce:016x}");
    let id = format!("{tag}.{seq}");
    let text = record(&case, site, selftest, &tag, &id, before, after);
    let name = site.name();
    let mut path = std::path::PathBuf::from(dir);
    path.push(format!("{name}.{id}.txt"));
    let mut options = std::fs::OpenOptions::new();
    if let Ok(mut file) = options.write(true).create_new(true).open(path) {
        let _ = file.write_all(text.as_bytes());
    }
}

/// getrandom(2) once; else CLOCK_MONOTONIC nanoseconds XOR a static's address.
fn nonce() -> u64 {
    let mut bytes = [0_u8; 8];
    // SAFETY: getrandom writes at most `bytes.len()` bytes into this buffer.
    let read = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    if read == 8 {
        return u64::from_ne_bytes(bytes);
    }
    // SAFETY: all-zero is a valid timespec; clock_gettime writes only it.
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: as above; a failed call leaves the zero value.
    let _ = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
    let nanos = (now.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(now.tv_nsec as u64);
    nanos ^ (&raw const PROCESS) as usize as u64
}

/// Every line is `rec=<pid>.<nonce>.<seq> key=value`.
fn record(
    case: &str,
    site: Site,
    selftest: bool,
    tag: &str,
    id: &str,
    before: &TaskStateSnapshot,
    after: &TaskStateSnapshot,
) -> String {
    let mut text = String::new();
    let name = site.name();
    let flag = u8::from(selftest);
    line(&mut text, id, format_args!("case={case}"));
    line(&mut text, id, format_args!("site={name}"));
    line(&mut text, id, format_args!("pid={tag}"));
    line(&mut text, id, format_args!("selftest={flag}"));
    // Exactly the fields each runner predicate compares besides xstate, in its
    // order. For `KernelEntry` they are context only: that check compares the
    // mask and every register against `entry_registers`, not these pairs.
    let (left, right) = (&before.registers, &after.registers);
    let orig_rax = match site {
        Site::Unchanged => Some(("orig_rax", left.orig_rax, right.orig_rax)),
        Site::AfterStep | Site::KernelEntry => None,
    };
    let masked = |eflags: u64| eflags & !ARITHMETIC;
    let fields = [
        ("mask", before.mask, after.mask),
        ("cs", left.cs, right.cs),
        ("ss", left.ss, right.ss),
        ("ds", left.ds, right.ds),
        ("es", left.es, right.es),
        ("fs", left.fs, right.fs),
        ("gs", left.gs, right.gs),
        ("fs_base", left.fs_base, right.fs_base),
        ("gs_base", left.gs_base, right.gs_base),
    ];
    let flags = [
        ("eflags", left.eflags, right.eflags),
        ("eflags_masked", masked(left.eflags), masked(right.eflags)),
    ];
    for (field, a, b) in fields.into_iter().chain(orig_rax).chain(flags) {
        line(&mut text, id, format_args!("{field}.a={a:#x}"));
        line(&mut text, id, format_args!("{field}.b={b:#x}"));
    }
    let (image_a, image_b) = (&before.xstate, &after.xstate);
    let (len_a, len_b) = (image_a.len(), image_b.len());
    line(&mut text, id, format_args!("xstate.len.a={len_a}"));
    line(&mut text, id, format_args!("xstate.len.b={len_b}"));
    for (label, image) in [("a", image_a), ("b", image_b)] {
        for (row, bytes) in image.chunks(32).enumerate() {
            let offset = row * 32;
            let mut hex = String::new();
            for byte in bytes {
                let _ = write!(hex, "{byte:02x}");
            }
            line(
                &mut text,
                id,
                format_args!("img.{label}.{offset:04x}={hex}"),
            );
        }
    }
    let mut count = 0_usize;
    for offset in 0..len_a.max(len_b) {
        let (a, b) = (image_a.get(offset), image_b.get(offset));
        if a != b {
            count += 1;
            let (a, b) = (side(a), side(b));
            line(&mut text, id, format_args!("diff.{offset:04x}={a},{b}"));
        }
    }
    line(&mut text, id, format_args!("diff.count={count}"));
    let verdict = match SavedExtendedStateLayout::xstate_semantic_eq(image_a, image_b) {
        XstateSemanticEq::Equal => "Equal".to_owned(),
        XstateSemanticEq::Different => "Different".to_owned(),
        XstateSemanticEq::NotComparable(reason) => format!("NotComparable({reason})"),
    };
    line(&mut text, id, format_args!("verdict={verdict}"));
    text
}

fn line(text: &mut String, id: &str, entry: std::fmt::Arguments<'_>) {
    let _ = writeln!(text, "rec={id} {entry}");
}

/// One image's byte at a differing offset, `--` past its end.
fn side(byte: Option<&u8>) -> String {
    match byte {
        Some(byte) => format!("{byte:02x}"),
        None => "--".to_owned(),
    }
}

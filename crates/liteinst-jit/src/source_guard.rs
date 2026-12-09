//! Source guard #2 (since W1 K1): one unit
//! test that reads every module of this crate as text and checks where
//! the calls that can kill, detach, wait on, raw-ptrace or single-step a
//! thread may appear.
//!
//! The rules, over every module the crate declares:
//! - the kill and detach tokens (`KILL`) appear only in `owned.rs` and
//!   `remote/seams.rs`;
//! - the wait token (`WAIT`) only in `owned.rs`, `tracee.rs` and
//!   `remote/seams.rs`;
//! - the raw ptrace tokens (`PTRACE`; a numeric request, 8 to kill or
//!   17 to detach, needs one) only in `tracee.rs`, `owned.rs` and
//!   `remote/seams.rs`;
//! - the single-step token (`STEP`) only in `tracee.rs` (the trait and
//!   its implementations), and exactly `CHECKED_STEP` times in
//!   `remote/checked.rs` (the checked seam's forwarding method and its
//!   table test); `remote.rs` holds none, because it runs each original
//!   instruction to a planted int3 (I11's one counted path is pinned by
//!   the plant rule instead);
//! - the raw syscall token (`SYSCALL`; a call by number reaches kill,
//!   tkill, ptrace or wait4 without any token above) only in
//!   `remote/seams.rs`, and exactly once in `exec.rs` (its CET
//!   shadow-stack status probe, pinned at `EXEC_SYSCALL`);
//! - `o1.rs`, the independent O1 oracle, holds the kill, wait and raw
//!   ptrace groups at exactly its pinned counts (`O1_KILL`, `O1_WAIT`,
//!   `O1_PTRACE`);
//! - W1 K1': the plant call exactly once in
//!   `remote.rs` (`PLANT`); a raw `/proc/<pid>/mem` open only in
//!   `tracee.rs` (`PROCMEM`); no discarded memory result anywhere
//!   (`SWALLOW`); the one unchecked owned-child exit in `owned.rs`
//!   (`ESCAPE`); the EXITKILL option and its one use in `remote.rs`
//!   (`EXITKILL`, `OWNED_OPTIONS`); no std `Child` wait outside the
//!   oracle's pinned two (`CHILD_WAIT`); `owned.rs`'s two pidfd raw
//!   syscalls (`OWNED_SYSCALL`); the engine's one release call and one
//!   finish call on an owned child, each pinned in `remote.rs`
//!   (`RELEASE_REAPED`, `OWNED_FINISH`); and exact-text pins (`PINNED_TEXT`): the
//!   custody's drop link, the pidfd kill, and the two memory-classifier
//!   call sites;
//! - the modules the scan reads are exactly the modules the crate
//!   declares: `lib.rs` plus every file module (`mod NAME;`) that any
//!   scanned file declares, so a new module cannot escape the scan.
//!
//! Every token is built with `concat!`, so this file holds none
//! literally, and it is scanned like every other module. The checking
//! logic is one function over (file, text) pairs, so the test runs it
//! on planted inputs before it runs it on the crate.

use std::collections::BTreeSet;

/// The kill and detach tokens.
const KILL: &[&str] = &[
    concat!("PTRACE_", "KILL"),
    concat!("PTRACE_", "DETACH"),
    concat!("libc::", "kill("),
    concat!("SYS_", "tkill"),
    concat!("SYS_", "tgkill"),
    concat!("tg", "kill("),
    concat!("pidfd_", "send_signal"),
];

/// The wait tokens. The waitpid call is the first: the planted inputs
/// build their wait calls from `WAIT[0]`. (No token is spelled out in
/// a comment here: the file is scanned too.)
const WAIT: &[&str] = &[
    concat!("wait", "pid("),
    concat!("wait", "4("),
    concat!("wait", "id("),
];

/// The raw ptrace tokens.
const PTRACE: &[&str] = &[
    concat!("libc::", "ptrace("),
    concat!("nix::sys::", "ptrace"),
];

/// The single-step token.
const STEP: &[&str] = &[concat!("single_", "step(")];

/// The raw syscall token: a call by number (the kill, thread-kill,
/// ptrace, wait4 or waitid numbers, ...) needs one, and would pass
/// every other rule. (This comment names no token: the file is
/// scanned too.)
const SYSCALL: &[&str] = &[concat!("libc::", "syscall(")];

// `owned.rs`'s pinned count of the raw syscall token (W1 K1'): exactly
// its two pidfd calls, `pidfd_open` at spawn and the kill through the
// pidfd. Nothing else may enter.
const OWNED_SYSCALL: usize = 2;

/// The plant call (W1 I11 at the new base): the one
/// original-step path, pinned at exactly one site in remote.rs.
const PLANT: &[&str] = &[concat!("planted::", "plant(")];

/// A raw `/proc/<pid>/mem` open (W1 K1'): code writes go
/// through the tracee's `write_code`, the only place that opens it.
const PROCMEM: &[&str] = &[concat!("/", "mem\"")];

/// A discarded memory result (W1 K1', crate-wide):
/// a memory error is never thrown away.
const SWALLOW: &[&str] = &[
    concat!("let _ = ", "write_mem("),
    concat!("let _ = ", "write_code("),
    concat!("let _ = ", "read_mem("),
];

/// An exit from an owned child with no kill and reap (W1 K1'):
/// exactly the one `release_without_reap` in owned.rs.
const ESCAPE: &[&str] = &[concat!("Manually", "Drop"), concat!("mem::", "forget")];

/// The EXITKILL option and its one use at the owned spawn (W1 K1').
/// o1.rs and tracee.rs (the oracle's and the test-seams
/// attach's own requests) may name the option freely.
const EXITKILL: &[&str] = &[concat!("PTRACE_O_", "EXITKILL")];
const OWNED_OPTIONS: &[&str] = &[concat!("set_options(", "OWNED_PTRACE_OPTIONS)")];

/// A `Child::wait` on a std handle (W1 K1'): after a raw
/// reap it could wait on a free pid. owned.rs holds none. o1.rs, the
/// independent oracle, keeps its two at exactly this count (its own
/// spawned child, reaped by its own waitpid first).
const CHILD_WAIT: &[&str] = &[concat!("child.", "wait(")];
const O1_CHILD_WAIT: usize = 2;

/// The engine's two ways to end an owned child (W1 K1'): the
/// release after the engine's own reap, and the finish the custody's
/// drop decides. Both are crate-visible, so each is pinned at its one
/// call site in remote.rs; owned.rs defines them; no other module may
/// name either. (This comment names neither token: the file is scanned
/// too.)
const RELEASE_REAPED: &[&str] = &[concat!("release_", "reaped(")];
const OWNED_FINISH: &[&str] = &[concat!(".finish(", "crate::owned::")];

/// The checked seam's pinned count of the single-step token (W1 K1'):
/// its forwarding `Tracee` method (the signature and the forwarded
/// call) and the #12x table test's one request. Nothing else may enter.
const CHECKED_STEP: usize = 3;

/// Exact texts that must each occur exactly once in their file when the
/// file is scanned: a NEW guard rule kind at W1 K1'.
/// An exact-text pin fails closed when the code is reformatted; that is
/// accepted. `(check, file, text)`.
const PINNED_TEXT: &[(&str, &str, &str)] = &[
    // The custody's drop runs the one cleanup decision.
    (
        "drop-link",
        "remote.rs",
        concat!(
            "owned.finish(",
            "crate::owned::cleanup(self.tracee.state()));"
        ),
    ),
    // The lost-wait cleanup kills through the pidfd.
    (
        "pidfd-kill",
        "owned.rs",
        concat!("Cleanup::KillByPidfd", " => {"),
    ),
    (
        "pidfd-kill",
        "owned.rs",
        concat!("libc::SYS_pidfd_", "send_signal,"),
    ),
    // The indirect resolve's and the RETURN exit's read faults go
    // through their one classifier each, whose own tests are
    // #12v and #12w: a site that bypasses it breaks the pin.
    (
        "mem-classify",
        "remote.rs",
        concat!("return Err(indirect_read_fault(", "failed, addr))"),
    ),
    (
        "mem-classify",
        "remote.rs",
        concat!("let slot = self.read_return_slot(", "state.rsp)?;"),
    ),
];

// `exec.rs`'s pinned count of the raw syscall token: its one call is
// `cet_shadow_stack_active`, an `arch_prctl(ARCH_SHSTK_STATUS)` query that
// reads the CET shadow-stack state into a local and can kill, wait on or
// trace nothing. Pinned at exactly this count (since W1 K1), so a
// second raw syscall cannot enter `exec.rs` unnoticed.
const EXEC_SYSCALL: usize = 1;

// `o1.rs`'s pinned counts of the kill, wait and raw ptrace groups, each
// group's tokens counted together, comments included. The O1 oracle
// makes its own ptrace, wait and kill calls on purpose: tracee.rs lines
// 14-15 (its module doc) state that the oracle does not use the tracee
// seam, so that it stays independent of the code it checks. So `o1.rs`
// is allowed these three groups BY NAME and at EXACTLY these counts
// (since W1 K1), and nothing new can enter it unnoticed. Read
// from `o1.rs` as it stands at liteinst2 main f09e8b50: the kill group
// is three process kills by ptrace request (one at the end of each run
// function, and one in the step-by-breakpoint failure path that
// 2ea49630 added) and one arrival signal; the wait token is at eight
// calls (2ea49630 added two reaps); the raw ptrace token is its one
// local request wrapper. Re-declared for W1 K1' from the
// counts of main's o1.rs, raised by new oracle calls, not loosened.
const O1_KILL: usize = 4;
const O1_WAIT: usize = 8;
const O1_PTRACE: usize = 1;

/// One token rule. A file in `allowed` may hold the tokens freely; a
/// file in `pinned` must hold them, counted together, exactly the
/// pinned number of times; every other scanned file must hold none.
struct Rule {
    /// The check's name, as in `ASSERT[#2:<check>]`.
    check: &'static str,
    tokens: &'static [&'static str],
    allowed: &'static [&'static str],
    pinned: &'static [(&'static str, usize)],
}

const RULES: &[Rule] = &[
    Rule {
        check: "kill",
        tokens: KILL,
        allowed: &["owned.rs", "remote/seams.rs"],
        pinned: &[("o1.rs", O1_KILL)],
    },
    Rule {
        check: "wait",
        tokens: WAIT,
        allowed: &["owned.rs", "tracee.rs", "remote/seams.rs"],
        pinned: &[("o1.rs", O1_WAIT)],
    },
    Rule {
        check: "ptrace",
        tokens: PTRACE,
        allowed: &["tracee.rs", "owned.rs", "remote/seams.rs"],
        pinned: &[("o1.rs", O1_PTRACE)],
    },
    // remote.rs makes NO single-step request: since 2ea49630 the engine
    // runs each original instruction to a planted int3 (`step_original`),
    // and the one-counted-path property (W1 I11) is carried by the plant
    // pin below. A single-step request anywhere but
    // the Tracee implementations (tracee.rs, and the checked seam in
    // remote/checked.rs, which only forwards it through its gate, pinned
    // at exactly `CHECKED_STEP`) fails this rule.
    Rule {
        check: "step",
        tokens: STEP,
        allowed: &["tracee.rs"],
        pinned: &[("remote/checked.rs", CHECKED_STEP)],
    },
    Rule {
        check: "plant-pin",
        tokens: PLANT,
        allowed: &[],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "procmem",
        tokens: PROCMEM,
        allowed: &["tracee.rs"],
        pinned: &[],
    },
    Rule {
        check: "swallow",
        tokens: SWALLOW,
        allowed: &[],
        pinned: &[],
    },
    Rule {
        check: "escape",
        tokens: ESCAPE,
        allowed: &[],
        pinned: &[("owned.rs", 1)],
    },
    Rule {
        check: "exitkill",
        tokens: EXITKILL,
        allowed: &["o1.rs", "tracee.rs"],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "exitkill-use",
        tokens: OWNED_OPTIONS,
        allowed: &[],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "child-wait",
        tokens: CHILD_WAIT,
        allowed: &[],
        pinned: &[("o1.rs", O1_CHILD_WAIT)],
    },
    Rule {
        check: "release-pin",
        tokens: RELEASE_REAPED,
        allowed: &["owned.rs"],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "finish-pin",
        tokens: OWNED_FINISH,
        allowed: &["owned.rs"],
        pinned: &[("remote.rs", 1)],
    },
    Rule {
        check: "syscall",
        tokens: SYSCALL,
        allowed: &["remote/seams.rs"],
        pinned: &[("exec.rs", EXEC_SYSCALL), ("owned.rs", OWNED_SYSCALL)],
    },
];

/// Every module of the crate, by its path under `src/`, as text. The
/// module-set check proves this list complete.
const MODULES: &[(&str, &str)] = &[
    ("lib.rs", include_str!("lib.rs")),
    ("attach.rs", include_str!("attach.rs")),
    ("cache.rs", include_str!("cache.rs")),
    ("decode.rs", include_str!("decode.rs")),
    ("exec.rs", include_str!("exec.rs")),
    ("fixtures.rs", include_str!("fixtures.rs")),
    ("handler.rs", include_str!("handler.rs")),
    ("harness.rs", include_str!("harness.rs")),
    ("indirect.rs", include_str!("indirect.rs")),
    ("o1.rs", include_str!("o1.rs")),
    ("owned.rs", include_str!("owned.rs")),
    ("pcmap.rs", include_str!("pcmap.rs")),
    ("placement.rs", include_str!("placement.rs")),
    ("recovery.rs", include_str!("recovery.rs")),
    ("refuse.rs", include_str!("refuse.rs")),
    ("remote.rs", include_str!("remote.rs")),
    ("remote/checked.rs", include_str!("remote/checked.rs")),
    ("remote/seams.rs", include_str!("remote/seams.rs")),
    ("source_guard.rs", include_str!("source_guard.rs")),
    ("state.rs", include_str!("state.rs")),
    ("tracee.rs", include_str!("tracee.rs")),
    ("translate.rs", include_str!("translate.rs")),
    ("types.rs", include_str!("types.rs")),
];

/// One broken rule.
#[derive(Debug, PartialEq, Eq)]
enum Violation {
    /// The scan does not read exactly the modules the crate declares.
    ModuleSet {
        not_scanned: Vec<String>,
        not_declared: Vec<String>,
    },
    /// `file`, which may not hold `token`, holds it `count` times.
    Forbidden {
        check: &'static str,
        file: &'static str,
        token: &'static str,
        count: usize,
    },
    /// `file` holds the rule's tokens `count` times together, not its
    /// pinned `pinned`.
    Pinned {
        check: &'static str,
        file: &'static str,
        count: usize,
        pinned: usize,
    },
    /// `file` holds the exact text `text` `count` times, not once.
    PinnedText {
        check: &'static str,
        file: &'static str,
        text: &'static str,
        count: usize,
    },
}

impl Violation {
    /// The failure text: the `ASSERT[#2:<check>]` tag, the file and
    /// the token or tokens.
    fn message(&self) -> String {
        match self {
            Violation::ModuleSet {
                not_scanned,
                not_declared,
            } => format!(
                "ASSERT[#2:modules] the scan must read exactly the declared modules: \
                 declared, not scanned {not_scanned:?}; scanned, not declared {not_declared:?}"
            ),
            Violation::Forbidden {
                check,
                file,
                token,
                count,
            } => format!(
                "ASSERT[#2:{check}] {file} holds `{token}` {count} time(s); \
                 it may appear only in {:?}",
                rule(check).allowed
            ),
            Violation::Pinned {
                check,
                file,
                count,
                pinned,
            } => format!(
                "ASSERT[#2:{check}] {file} holds {:?} {count} time(s) together; \
                 pinned at exactly {pinned}",
                rule(check).tokens
            ),
            Violation::PinnedText {
                check,
                file,
                text,
                count,
            } => format!(
                "ASSERT[#2:{check}] {file} holds the pinned text `{text}` {count} time(s); \
                 it must appear exactly once"
            ),
        }
    }
}

/// The rule named `check`.
fn rule(check: &str) -> &'static Rule {
    RULES
        .iter()
        .find(|r| r.check == check)
        .expect("every violation names a rule")
}

/// The file modules that `text` declares (`mod NAME;`, after any
/// attributes and visibility on the same line), by name. Inline
/// modules (`mod NAME {`) are not file modules and are skipped.
fn declared_file_modules(text: &str) -> Vec<&str> {
    let mut names = Vec::new();
    for line in text.lines() {
        let mut rest = line.trim();
        while rest.starts_with("#[") {
            match rest.find(']') {
                Some(end) => rest = rest[end + 1..].trim_start(),
                None => break,
            }
        }
        if let Some(after) = rest.strip_prefix("pub") {
            if let Some(scope) = after.strip_prefix('(')
                && let Some(end) = scope.find(')')
            {
                rest = scope[end + 1..].trim_start();
            } else if after.starts_with(' ') {
                rest = after.trim_start();
            }
        }
        let Some(after) = rest.strip_prefix("mod ") else {
            continue;
        };
        let after = after.trim_start();
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let (name, tail) = after.split_at(end);
        if !name.is_empty() && tail.trim_start().starts_with(';') {
            names.push(name);
        }
    }
    names
}

/// Every broken rule in `files` (path under `src/`, text), in a fixed
/// order: the module set first, then each rule over each file. Empty
/// when every rule holds.
fn check(files: &[(&'static str, &str)]) -> Vec<Violation> {
    let mut found = Vec::new();
    let scanned: BTreeSet<String> = files.iter().map(|(file, _)| file.to_string()).collect();
    let mut declared = BTreeSet::from([String::from("lib.rs")]);
    for (file, text) in files {
        // A file `x.rs` other than the crate root keeps its file
        // modules in `x/`.
        let dir = match *file {
            "lib.rs" => String::new(),
            other => format!("{}/", other.trim_end_matches(".rs")),
        };
        for name in declared_file_modules(text) {
            declared.insert(format!("{dir}{name}.rs"));
        }
    }
    if declared != scanned {
        found.push(Violation::ModuleSet {
            not_scanned: declared.difference(&scanned).cloned().collect(),
            not_declared: scanned.difference(&declared).cloned().collect(),
        });
    }
    for rule in RULES {
        for &(file, text) in files {
            if rule.allowed.contains(&file) {
                continue;
            }
            if let Some(&(_, pinned)) = rule.pinned.iter().find(|(pin, _)| *pin == file) {
                let count: usize = rule
                    .tokens
                    .iter()
                    .map(|token| text.matches(*token).count())
                    .sum();
                if count != pinned {
                    found.push(Violation::Pinned {
                        check: rule.check,
                        file,
                        count,
                        pinned,
                    });
                }
                continue;
            }
            for &token in rule.tokens {
                let count = text.matches(token).count();
                if count > 0 {
                    found.push(Violation::Forbidden {
                        check: rule.check,
                        file,
                        token,
                        count,
                    });
                }
            }
        }
    }
    // Exact-text pins, for each pinned file that is scanned (the module
    // set check above already reports a declared module that is not).
    for &(check, pin_file, text) in PINNED_TEXT {
        for &(file, contents) in files {
            if file != pin_file {
                continue;
            }
            let count = contents.matches(text).count();
            if count != 1 {
                found.push(Violation::PinnedText {
                    check,
                    file,
                    text,
                    count,
                });
            }
        }
    }
    found
}

mod tests {
    use super::*;

    /// #2: the I3 and I11 token rules hold over every module of the
    /// crate, and the scan reads exactly the modules the crate
    /// declares. Planted inputs first prove that the checking function
    /// reports a violation by file and token, that it allows by file,
    /// and that `o1.rs`'s pins are exact.
    #[test]
    fn kill_detach_and_wait_calls_live_only_in_owned_tracee_and_seams() {
        // A kill call planted in a module outside the allowed set is
        // the one violation, named by file and token.
        let kill_text = concat!("fn f(pid: i32) { unsafe { libc::", "kill(pid, 9) }; }\n");
        let in_harness = [("lib.rs", "pub mod harness;\n"), ("harness.rs", kill_text)];
        assert_eq!(
            check(&in_harness),
            vec![Violation::Forbidden {
                check: "kill",
                file: "harness.rs",
                token: KILL[2],
                count: 1,
            }],
            "ASSERT[#2:planted] a kill token planted in harness.rs must be its one violation"
        );
        // A call by number planted outside the allowed set is the one
        // violation, under the raw syscall rule, though it names no kill
        // token.
        let syscall_text = concat!(
            "fn g(pid: i32) { unsafe { libc::",
            "syscall(libc::SYS_kill, pid, 9) }; }\n"
        );
        let syscall_in_harness = [
            ("lib.rs", "pub mod harness;\n"),
            ("harness.rs", syscall_text),
        ];
        assert_eq!(
            check(&syscall_in_harness),
            vec![Violation::Forbidden {
                check: "syscall",
                file: "harness.rs",
                token: SYSCALL[0],
                count: 1,
            }],
            "ASSERT[#2:planted] a raw syscall planted in harness.rs must be its one violation"
        );
        // The same text in an allowed module passes: the rule is by file.
        // (owned.rs also carries its own pins, so only the kill token is
        // new here.)
        let owned_pins = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            ESCAPE[0], SYSCALL[0], SYSCALL[0], PINNED_TEXT[1].2, PINNED_TEXT[2].2
        );
        let owned_with_kill = format!("{owned_pins}{kill_text}");
        let in_owned = [
            ("lib.rs", "pub mod owned;\n"),
            ("owned.rs", owned_with_kill.as_str()),
        ];
        assert_eq!(
            check(&in_owned),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] the planted kill token must pass in owned.rs"
        );
        // `o1.rs` at exactly its pinned counts passes, and one more wait
        // call breaks its pin.
        let mut o1_text = String::new();
        for (tokens, count) in [
            (KILL, O1_KILL),
            (WAIT, O1_WAIT),
            (PTRACE, O1_PTRACE),
            (CHILD_WAIT, O1_CHILD_WAIT),
        ] {
            for _ in 0..count {
                o1_text.push_str(tokens[0]);
                o1_text.push('\n');
            }
        }
        let o1_more = format!("{o1_text}{}\n", WAIT[0]);
        let o1_exact = [("lib.rs", "pub mod o1;\n"), ("o1.rs", o1_text.as_str())];
        assert_eq!(
            check(&o1_exact),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] o1.rs at exactly its pinned counts must pass"
        );
        let o1_extra = [("lib.rs", "pub mod o1;\n"), ("o1.rs", o1_more.as_str())];
        assert_eq!(
            check(&o1_extra),
            vec![Violation::Pinned {
                check: "wait",
                file: "o1.rs",
                count: O1_WAIT + 1,
                pinned: O1_WAIT,
            }],
            "ASSERT[#2:planted] one more wait call in o1.rs must break its pinned count"
        );
        // W1 K1' rules. A remote.rs and an owned.rs that
        // hold exactly their pins pass; each planted change is its one
        // violation.
        let drop_link = PINNED_TEXT[0].2;
        let remote_with = |plants: usize, exitkills: usize, uses: usize, link: &str| {
            let mut s = String::new();
            for (token, n) in [
                (PLANT[0], plants),
                (EXITKILL[0], exitkills),
                (OWNED_OPTIONS[0], uses),
                (RELEASE_REAPED[0], 1),
            ] {
                for _ in 0..n {
                    s.push_str(token);
                    s.push('\n');
                }
            }
            s.push_str(link);
            s.push('\n');
            for &(_, _, text) in &PINNED_TEXT[3..] {
                s.push_str(text);
                s.push('\n');
            }
            s
        };
        let owned_with = |escapes: usize, syscalls: usize, extra: &str| {
            let mut s = String::new();
            for (token, n) in [(ESCAPE[0], escapes), (SYSCALL[0], syscalls)] {
                for _ in 0..n {
                    s.push_str(token);
                    s.push('\n');
                }
            }
            s.push_str(PINNED_TEXT[1].2);
            s.push('\n');
            s.push_str(PINNED_TEXT[2].2);
            s.push('\n');
            s.push_str(extra);
            s
        };
        let in_remote = |text: &str| check(&[("lib.rs", "pub mod remote;\n"), ("remote.rs", text)]);
        let in_owned = |text: &str| check(&[("lib.rs", "pub mod owned;\n"), ("owned.rs", text)]);
        assert_eq!(
            in_remote(&remote_with(1, 1, 1, drop_link)),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] remote.rs at exactly its pins must pass"
        );
        for plants in [0, 2] {
            assert_eq!(
                in_remote(&remote_with(plants, 1, 1, drop_link)),
                vec![Violation::Pinned {
                    check: "plant-pin",
                    file: "remote.rs",
                    count: plants,
                    pinned: 1,
                }],
                "ASSERT[#2:planted] {plants} plant calls in remote.rs must break the plant pin"
            );
        }
        assert_eq!(
            in_remote(&remote_with(1, 2, 1, drop_link)),
            vec![Violation::Pinned {
                check: "exitkill",
                file: "remote.rs",
                count: 2,
                pinned: 1,
            }],
            "ASSERT[#2:planted] a second EXITKILL in remote.rs must break its pin"
        );
        assert_eq!(
            in_remote(&remote_with(1, 1, 0, drop_link)),
            vec![Violation::Pinned {
                check: "exitkill-use",
                file: "remote.rs",
                count: 0,
                pinned: 1,
            }],
            "ASSERT[#2:planted] a spawn without the named options must break the use pin"
        );
        let edited_link = drop_link.replace("cleanup(", "cleanup_any(");
        assert_eq!(
            in_remote(&remote_with(1, 1, 1, &edited_link)),
            vec![Violation::PinnedText {
                check: "drop-link",
                file: "remote.rs",
                text: drop_link,
                count: 0,
            }],
            "ASSERT[#2:planted] an edited drop link must break its text pin"
        );
        // A missing drop link also loses remote.rs's one finish call.
        assert_eq!(
            in_remote(&remote_with(1, 1, 1, "")),
            vec![
                Violation::Pinned {
                    check: "finish-pin",
                    file: "remote.rs",
                    count: 0,
                    pinned: 1,
                },
                Violation::PinnedText {
                    check: "drop-link",
                    file: "remote.rs",
                    text: drop_link,
                    count: 0,
                },
            ],
            "ASSERT[#2:planted] a missing drop link must break its text pin and the finish pin"
        );
        // A second release or finish call in remote.rs breaks its pin.
        for (token, check_name) in [
            (RELEASE_REAPED[0], "release-pin"),
            (OWNED_FINISH[0], "finish-pin"),
        ] {
            let text = format!("{}{token}\n", remote_with(1, 1, 1, drop_link));
            assert_eq!(
                in_remote(&text),
                vec![Violation::Pinned {
                    check: check_name,
                    file: "remote.rs",
                    count: 2,
                    pinned: 1,
                }],
                "ASSERT[#2:planted] a second `{token}` in remote.rs must break its pin"
            );
        }
        // The checked seam at exactly its single-step pin passes, and one
        // more request breaks it.
        let with_checked = |steps: usize| {
            let remote = format!("mod checked;\n{}", remote_with(1, 1, 1, drop_link));
            let checked = format!("{}\n", STEP[0]).repeat(steps);
            check(&[
                ("lib.rs", "pub mod remote;\n"),
                ("remote.rs", remote.as_str()),
                ("remote/checked.rs", checked.as_str()),
            ])
        };
        assert_eq!(
            with_checked(CHECKED_STEP),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] remote/checked.rs at exactly its single-step pin must pass"
        );
        assert_eq!(
            with_checked(CHECKED_STEP + 1),
            vec![Violation::Pinned {
                check: "step",
                file: "remote/checked.rs",
                count: CHECKED_STEP + 1,
                pinned: CHECKED_STEP,
            }],
            "ASSERT[#2:planted] one more single-step request in remote/checked.rs must break its pin"
        );
        assert_eq!(
            in_owned(&owned_with(1, 2, "")),
            Vec::<Violation>::new(),
            "ASSERT[#2:planted] owned.rs at exactly its pins must pass"
        );
        for escapes in [0, 2] {
            assert_eq!(
                in_owned(&owned_with(escapes, 2, "")),
                vec![Violation::Pinned {
                    check: "escape",
                    file: "owned.rs",
                    count: escapes,
                    pinned: 1,
                }],
                "ASSERT[#2:planted] {escapes} unchecked exits in owned.rs must break the escape pin"
            );
        }
        for syscalls in [1, 3] {
            assert_eq!(
                in_owned(&owned_with(1, syscalls, "")),
                vec![Violation::Pinned {
                    check: "syscall",
                    file: "owned.rs",
                    count: syscalls,
                    pinned: OWNED_SYSCALL,
                }],
                "ASSERT[#2:planted] {syscalls} raw syscalls in owned.rs must break its pin of 2"
            );
        }
        let child_wait = format!("{}\n", CHILD_WAIT[0]);
        assert_eq!(
            in_owned(&owned_with(1, 2, &child_wait)),
            vec![Violation::Forbidden {
                check: "child-wait",
                file: "owned.rs",
                token: CHILD_WAIT[0],
                count: 1,
            }],
            "ASSERT[#2:child-wait] a std wait in owned.rs must be its one violation"
        );
        let pidfd_kill = PINNED_TEXT[2].2;
        let no_pidfd_kill = owned_with(1, 2, "").replace(pidfd_kill, "");
        assert_eq!(
            in_owned(&no_pidfd_kill),
            vec![Violation::PinnedText {
                check: "pidfd-kill",
                file: "owned.rs",
                text: pidfd_kill,
                count: 0,
            }],
            "ASSERT[#2:planted] a cleanup that skips the pidfd kill must break its text pin"
        );
        for (token, check_name) in [
            (PROCMEM[0], "procmem"),
            (SWALLOW[2], "swallow"),
            (RELEASE_REAPED[0], "release-pin"),
            (OWNED_FINISH[0], "finish-pin"),
        ] {
            let planted = format!("{token}\n");
            assert_eq!(
                check(&[
                    ("lib.rs", "pub mod harness;\n"),
                    ("harness.rs", planted.as_str())
                ]),
                vec![Violation::Forbidden {
                    check: check_name,
                    file: "harness.rs",
                    token,
                    count: 1,
                }],
                "ASSERT[#2:{check_name}] a planted `{token}` in harness.rs must be its one violation"
            );
        }
        // A declared module the scan does not read is reported.
        let hidden = [
            ("lib.rs", "pub mod harness;\nmod hidden;\n"),
            ("harness.rs", ""),
        ];
        assert_eq!(
            check(&hidden),
            vec![Violation::ModuleSet {
                not_scanned: vec!["hidden.rs".to_string()],
                not_declared: Vec::new(),
            }],
            "ASSERT[#2:planted] a declared module outside the scan must be reported"
        );
        // The crate itself: no violation at all.
        let found = check(MODULES);
        assert!(
            found.is_empty(),
            "{}",
            found
                .iter()
                .map(Violation::message)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

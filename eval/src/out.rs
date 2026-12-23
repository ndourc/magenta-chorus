//! Run metadata (commit, machine, compiler, time) and CSV writing.
//!
//! Every CSV starts with `# key: value` lines, then one header row. Nothing
//! here is typed in by hand: it is read from git, the OS and the compiler
//! when the run starts.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub struct Meta {
    pub lines: Vec<(String, String)>,
}

fn git(args: &[&str]) -> Option<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent()?;
    let out = Command::new("git").arg("-C").arg(root).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// UTC time as `YYYY-MM-DDTHH:MM:SSZ`, from the system clock.
pub fn utc_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Days since 1970-01-01 to a civil date (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

pub fn collect() -> Meta {
    use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};
    let sys = System::new_with_specifics(RefreshKind::new().with_cpu(CpuRefreshKind::everything()).with_memory(MemoryRefreshKind::everything()));
    let cpu = sys.cpus().first().map(|c| c.brand().trim().to_string()).unwrap_or_else(|| "unknown".into());
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).map(|s| if s.is_empty() { "no" } else { "yes" }.to_string());
    let none = || "unknown".to_string();
    let lines = vec![
        ("tool".into(), "chorus-eval".into()),
        ("run_started_utc".into(), utc_now()),
        ("commit".into(), git(&["rev-parse", "HEAD"]).unwrap_or_else(none)),
        ("commit_has_uncommitted_changes".into(), dirty.unwrap_or_else(none)),
        ("build_profile".into(), if cfg!(debug_assertions) { "debug" } else { "release" }.into()),
        ("rustc".into(), env!("CHORUS_EVAL_RUSTC").into()),
        ("cpu".into(), cpu),
        ("cpu_physical_cores".into(), sys.physical_core_count().map(|n| n.to_string()).unwrap_or_else(none)),
        ("cpu_logical_cpus".into(), sys.cpus().len().to_string()),
        ("ram_bytes".into(), sys.total_memory().to_string()),
        ("os".into(), System::long_os_version().unwrap_or_else(none)),
        ("kernel".into(), System::kernel_version().unwrap_or_else(none)),
        ("arch".into(), System::cpu_arch().unwrap_or_else(none)),
        ("command".into(), std::env::args().collect::<Vec<_>>().join(" ")),
    ];
    Meta { lines }
}

fn field(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub struct Csv {
    w: BufWriter<File>,
    width: usize,
    pub path: PathBuf,
}

impl Csv {
    pub fn create(dir: &Path, name: &str, meta: &Meta, experiment: &str, params: &[(&str, String)], columns: &[&str]) -> std::io::Result<Csv> {
        let path = dir.join(name);
        let mut w = BufWriter::new(File::create(&path)?);
        writeln!(w, "# experiment: {experiment}")?;
        for (k, v) in &meta.lines {
            writeln!(w, "# {k}: {}", v.replace('\n', " "))?;
        }
        for (k, v) in params {
            writeln!(w, "# param.{k}: {v}")?;
        }
        writeln!(w, "{}", columns.join(","))?;
        Ok(Csv { w, width: columns.len(), path })
    }

    pub fn row(&mut self, values: Vec<String>) -> std::io::Result<()> {
        assert_eq!(values.len(), self.width, "row width in {}", self.path.display());
        let line: Vec<String> = values.iter().map(|v| field(v)).collect();
        writeln!(self.w, "{}", line.join(","))
    }

    pub fn finish(mut self) -> std::io::Result<()> {
        self.w.flush()
    }
}

/// Shorthand for building rows.
#[macro_export]
macro_rules! row {
    ($($v:expr),* $(,)?) => { vec![$($v.to_string()),*] };
}

pub fn opt<T: ToString>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}

use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use proxy_domain::{RuleEntry, RuleSource};

pub const RULES_FILENAME: &str = "rules.json";

/// Load persisted user rules from `<runtime_dir>/rules.json`. Returns an empty `Vec` if missing or invalid.
#[must_use]
pub fn load_rules(runtime_dir: &Path) -> Vec<RuleEntry> {
    let path = runtime_dir.join(RULES_FILENAME);
    let Ok(bytes) = fs::read(&path) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<RuleEntry>>(&bytes).unwrap_or_default()
}

/// Persist user rules atomically (`0600` on Unix) to `<runtime_dir>/rules.json`.
pub fn save_rules_atomic(runtime_dir: &Path, rules: &[RuleEntry]) -> std::io::Result<()> {
    fs::create_dir_all(runtime_dir)?;
    let user_rules: Vec<&RuleEntry> = rules
        .iter()
        .filter(|r| r.source == RuleSource::User)
        .collect();
    let payload = serde_json::to_vec_pretty(&user_rules)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

    let target = runtime_dir.join(RULES_FILENAME);
    let tmp = runtime_dir.join(format!("{RULES_FILENAME}.tmp.{}", std::process::id()));
    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp)?;
        file.write_all(&payload)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, &target)
}

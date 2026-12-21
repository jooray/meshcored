//! Puts the build id into `MESHCORED_BUILD`: the short git commit, with `-dirty` when the working
//! tree had uncommitted changes, or `unknown` outside a git checkout. `MESHCORED_BUILD_ID` in the
//! environment overrides it (for builds from a source tarball).

use std::path::PathBuf;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn main() {
    println!("cargo:rerun-if-env-changed=MESHCORED_BUILD_ID");
    let id = match std::env::var("MESHCORED_BUILD_ID") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => match git(&["rev-parse", "--short=12", "HEAD"]) {
            Some(hash) => {
                // A rebuild follows a commit, a checkout, a change of the index, or an edit of any
                // crate source (so `-dirty` is right). Paths come from git, so worktrees work too.
                println!("cargo:rerun-if-changed=..");
                for p in ["HEAD", "index", "packed-refs"] {
                    if let Some(path) = git(&["rev-parse", "--git-path", p]) {
                        println!("cargo:rerun-if-changed={}", PathBuf::from(path).display());
                    }
                }
                if let Some(head_ref) = git(&["symbolic-ref", "-q", "HEAD"]) {
                    if let Some(path) = git(&["rev-parse", "--git-path", &head_ref]) {
                        println!("cargo:rerun-if-changed={}", PathBuf::from(path).display());
                    }
                }
                // Untracked files do not count: scratch files must not mark a release build dirty.
                let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).is_some();
                if dirty {
                    format!("{hash}-dirty")
                } else {
                    hash
                }
            }
            None => "unknown".to_string(),
        },
    };
    println!("cargo:rustc-env=MESHCORED_BUILD={id}");
}

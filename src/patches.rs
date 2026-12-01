//! Patches: proposed changes to a forge repository, reviewed and merged on
//! the site.
//!
//! A patch is a branch from somewhere else: another repository on this server
//! (a member's own copy), or an http(s) address fetched like a mirror. Each
//! time its author updates it, gitweb fetches the branch again into a new
//! *revision*, `refs/patches/<number>/<revision>` in the target repository,
//! so every revision stays readable after the next one arrives. The site
//! keeps the patch itself (title, text, reviews, comments) and calls these
//! operations through the forge's admin API:
//!
//! * [`fetch`]  — take the source branch as revision `K` of patch `N`
//! * [`state`]  — where revision `K` stands against the target branch: merge
//!   base, commits ahead and behind, whether it merges cleanly, and which
//!   files conflict
//! * [`commits`] — the commits it adds
//! * [`diff`]   — its diff against the merge base, or against an earlier
//!   revision (what changed since the last review)
//! * [`merge`]  — merge it, with a merge commit or as a fast-forward, only if
//!   the revision and the target are still the ones the reviewer saw
//!
//! Merging never touches a working tree: `git merge-tree --write-tree` builds
//! the merged tree from objects, `commit-tree` makes the commit, and
//! `update-ref` moves the branch only if it still points where it did (a push
//! in between makes the merge fail rather than undo the push). Hooks are off
//! for every command, fetched objects are checked, and a fetch from an
//! address goes through the mirror proxy under the mirrors' rules.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::forge::{self, ForgeConfig};
use crate::gitcmd::{
    self, capture_capped, harden_env, own_process_group, valid_ref, GitError, GIT,
};

/// The most commits listed for one revision.
pub const MAX_COMMITS: usize = 250;
/// The most diff text returned.
pub const MAX_DIFF: usize = 1024 * 1024;
/// The highest patch or revision number.
pub const MAX_NUMBER: u32 = 1_000_000;
/// Longest one fetch may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(600);
/// Longest any other step may take.
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest merge message kept.
const MAX_MESSAGE: usize = 8 * 1024;

/// Where a patch's branch comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A branch of another repository on this server.
    Local {
        /// The repository's name.
        repo: String,
        /// The branch.
        branch: String,
    },
    /// A branch at an http(s) address.
    Url {
        /// The repository's address.
        url: String,
        /// The branch.
        branch: String,
    },
}

/// Where a revision stands against the target branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// The revision's commit.
    pub head: String,
    /// The target branch's commit.
    pub target: String,
    /// Their merge base ('' for unrelated histories).
    pub merge_base: String,
    /// Commits the revision adds.
    pub ahead: u64,
    /// Commits the target gained since the revision branched off.
    pub behind: u64,
    /// `None` when the revision adds nothing (already merged).
    pub mergeable: Option<bool>,
    /// The paths that conflict, when it does not merge cleanly.
    pub conflicts: Vec<String>,
}

/// One commit of a revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitRow {
    /// The full id.
    pub sha: String,
    /// The abbreviated id.
    pub short: String,
    /// The author's name.
    pub author: String,
    /// The author date (unix time).
    pub ts: i64,
    /// The first line of the message.
    pub subject: String,
}

/// How [`merge`] lands a revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Always a merge commit.
    Merge,
    /// Only if the target hasn't moved since the revision branched off.
    FastForward,
}

/// Who merges, and what the merge commit says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signature {
    /// The merger's name.
    pub name: String,
    /// The merger's address.
    pub email: String,
    /// The merge commit's message ('' for a default).
    pub message: String,
}

/// A branch name: a valid ref, at most 200 bytes, not starting with `refs/`
/// (the source's branches only).
#[must_use]
pub fn valid_branch(branch: &str) -> bool {
    branch.len() <= 200
        && valid_ref(branch)
        && !branch.starts_with("refs/")
        && !branch.contains(':')
}

/// The ref holding revision `revision` of patch `number`.
#[must_use]
pub fn revision_ref(number: u32, revision: u32) -> String {
    format!("refs/patches/{number}/{revision}")
}

fn check_numbers(number: u32, revision: u32) -> Result<(), GitError> {
    if number == 0 || revision == 0 || number > MAX_NUMBER || revision > MAX_NUMBER {
        return Err(GitError::BadRequest(
            "invalid patch or revision number".to_string(),
        ));
    }
    Ok(())
}

/// The target: a repository the forge created (not a mirror, whose fetches
/// would prune the patches away).
fn target_dir(root: &Path, name: &str) -> Result<PathBuf, GitError> {
    let dir = forge::managed(root, name)?;
    if forge::is_mirror(&dir) || !dir.join(forge::OWNED_MARKER).is_file() {
        return Err(GitError::BadRequest(
            "patches go to the forge's own repositories, not to mirrors".to_string(),
        ));
    }
    Ok(dir)
}

/// Run git in `dir` and return its exit code and stdout, or the last line of
/// its stderr as the error when `check` is set.
fn run(
    dir: &Path,
    pre: &[&str],
    args: &[&str],
    env: &[(&str, &str)],
    timeout: Duration,
    max: usize,
    check: bool,
) -> Result<(i32, Vec<u8>), GitError> {
    let mut cmd = Command::new(GIT);
    cmd.arg("--no-pager")
        .arg("-c")
        .arg("safe.directory=*")
        .arg("-c")
        .arg("core.hooksPath=/dev/null");
    for a in pre {
        cmd.arg(a);
    }
    cmd.arg("-C").arg(dir);
    for a in args {
        cmd.arg(a);
    }
    harden_env(&mut cmd, None);
    for (k, v) in env {
        cmd.env(k, v);
    }
    own_process_group(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = gitcmd::spawn(cmd)?;
    let cap = capture_capped(&mut child, max, timeout);
    if cap.timed_out {
        return Err(GitError::Failed("git timed out".to_string()));
    }
    if check && cap.code != 0 && !cap.capped {
        let err = String::from_utf8_lossy(&cap.err);
        return Err(GitError::Failed(
            err.lines()
                .last()
                .unwrap_or("git failed")
                .trim()
                .to_string(),
        ));
    }
    Ok((cap.code, cap.out))
}

fn text(out: &[u8]) -> String {
    String::from_utf8_lossy(out).trim().to_string()
}

/// The object `rev` names, or `None`.
fn resolve(dir: &Path, rev: &str) -> Option<String> {
    let spec = format!("{rev}^{{commit}}");
    let (code, out) = run(
        dir,
        &[],
        &["rev-parse", "--verify", "--quiet", &spec],
        &[],
        STEP_TIMEOUT,
        4096,
        false,
    )
    .ok()?;
    let sha = text(&out);
    (code == 0 && sha.len() >= 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())).then_some(sha)
}

fn branch_ref(branch: &str) -> Result<String, GitError> {
    if !valid_branch(branch) {
        return Err(GitError::BadRequest("invalid branch name".to_string()));
    }
    Ok(format!("refs/heads/{branch}"))
}

// The fetch lease serializes staging in this repository. A published ref
// is immutable, including retries after a lost HTTP response or database error.
fn publish_revision(
    dir: &Path,
    number: u32,
    revision: u32,
    sha: String,
) -> Result<String, GitError> {
    if revision > 1 && resolve(dir, &revision_ref(number, revision - 1)).as_ref() == Some(&sha) {
        return Ok(sha); // unchanged: leave the next number available
    }
    run(
        dir,
        &[],
        &["update-ref", &revision_ref(number, revision), &sha, ""],
        &[],
        STEP_TIMEOUT,
        4096,
        true,
    )?;
    Ok(sha)
}

/// Fetch the source branch as revision `revision` of patch `number` in `name`,
/// and return the commit it points at. A retry returns the already-published head.
///
/// # Errors
/// [`GitError::BadRequest`] for a bad name, number, branch or address, or a
/// source that is the target itself; [`GitError::NotFound`] for a missing
/// repository or branch; [`GitError::Failed`] if the fetch fails.
pub fn fetch(
    root: &Path,
    name: &str,
    number: u32,
    revision: u32,
    source: &Source,
    config: &ForgeConfig,
) -> Result<String, GitError> {
    check_numbers(number, revision)?;
    let dir = target_dir(root, name)?;
    let _lease = crawlcore::storefile::WriterLease::acquire(dir.join("forge-patch-fetch"))
        .map_err(|e| GitError::Failed(format!("cannot reserve a patch fetch: {e}")))?;
    let dest = revision_ref(number, revision);
    if let Some(head) = resolve(&dir, &dest) {
        if revision == 1
            || resolve(&dir, &revision_ref(number, revision - 1)).as_ref() != Some(&head)
        {
            return Ok(head);
        }
        // Older versions created a ref even for a no-change update, which the
        // site never recorded. Release that unused number under the fetch lease.
        run(
            &dir,
            &[],
            &["update-ref", "-d", &dest, &head],
            &[],
            STEP_TIMEOUT,
            4096,
            true,
        )?;
    }
    let (pre, from, src_ref): (Vec<String>, String, String) = match source {
        Source::Local { repo, branch } => {
            let src_ref = branch_ref(branch)?;
            if repo == name {
                // the target's own branch: no fetch, just point the revision at it
                let sha = resolve(&dir, &src_ref)
                    .ok_or_else(|| GitError::NotFound("no such branch".to_string()))?;
                return publish_revision(&dir, number, revision, sha);
            }
            let src = gitcmd::resolve_repo(root, repo)?;
            let pre = vec![
                "-c".to_string(),
                "protocol.allow=never".to_string(),
                "-c".to_string(),
                "protocol.file.allow=always".to_string(),
            ];
            (
                pre,
                src.path.as_path().to_string_lossy().into_owned(),
                src_ref,
            )
        }
        Source::Url { url, branch } => {
            if config.mirror_proxy.is_empty() && !config.mirror_direct {
                return Err(GitError::BadRequest(
                    "fetching from an address is off: gitweb has no --mirror-proxy".to_string(),
                ));
            }
            if !forge::valid_mirror_url(url, config.mirror_proxy.is_empty()) {
                return Err(GitError::BadRequest("invalid address".to_string()));
            }
            let mut pre: Vec<String> = [
                "protocol.allow=never",
                "protocol.http.allow=always",
                "protocol.https.allow=always",
                "http.followRedirects=false",
                "credential.helper=",
                "core.askPass=",
            ]
            .iter()
            .flat_map(|c| ["-c".to_string(), (*c).to_string()])
            .collect();
            if !config.mirror_proxy.is_empty() {
                pre.push("-c".to_string());
                pre.push(format!("http.proxy={}", config.mirror_proxy));
            }
            (pre, url.clone(), branch_ref(branch)?)
        }
    };
    let mut pre = pre;
    pre.extend(["-c".to_string(), "fetch.fsckObjects=true".to_string()]);
    let pre_refs: Vec<&str> = pre.iter().map(String::as_str).collect();
    let staging = "refs/forge-staging/patch-fetch";
    let refspec = format!("+{src_ref}:{staging}");
    run(
        &dir,
        &pre_refs,
        &[
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-recurse-submodules",
            "--",
            &from,
            &refspec,
        ],
        &[],
        FETCH_TIMEOUT,
        64 * 1024,
        true,
    )?;
    let head = resolve(&dir, staging)
        .ok_or_else(|| GitError::NotFound("the branch fetched no commit".to_string()))?;
    let result = publish_revision(&dir, number, revision, head);
    run(
        &dir,
        &[],
        &["update-ref", "-d", staging],
        &[],
        STEP_TIMEOUT,
        4096,
        true,
    )?;
    result
}

fn count(dir: &Path, range: &str) -> u64 {
    run(
        dir,
        &[],
        &["rev-list", "--count", range, "--"],
        &[],
        STEP_TIMEOUT,
        4096,
        false,
    )
    .ok()
    .and_then(|(code, out)| (code == 0).then(|| text(&out).parse().ok()).flatten())
    .unwrap_or(0)
}

/// Where revision `revision` of patch `number` stands against `target`.
///
/// # Errors
/// [`GitError::NotFound`] for a missing repository, revision or branch.
pub fn state(
    root: &Path,
    name: &str,
    number: u32,
    revision: u32,
    target: &str,
) -> Result<State, GitError> {
    check_numbers(number, revision)?;
    let dir = target_dir(root, name)?;
    let head = resolve(&dir, &revision_ref(number, revision))
        .ok_or_else(|| GitError::NotFound("no such revision".to_string()))?;
    let target_sha = resolve(&dir, &branch_ref(target)?)
        .ok_or_else(|| GitError::NotFound("no such target branch".to_string()))?;
    let (code, out) = run(
        &dir,
        &[],
        &["merge-base", &target_sha, &head],
        &[],
        STEP_TIMEOUT,
        4096,
        false,
    )?;
    let merge_base = if code == 0 { text(&out) } else { String::new() };
    let ahead = count(&dir, &format!("{target_sha}..{head}"));
    let behind = count(&dir, &format!("{head}..{target_sha}"));
    let (mergeable, conflicts) = if ahead == 0 {
        (None, Vec::new())
    } else {
        let (ok, conflicts, _) = merge_tree(&dir, &target_sha, &head)?;
        (Some(ok), conflicts)
    };
    Ok(State {
        head,
        target: target_sha,
        merge_base,
        ahead,
        behind,
        mergeable,
        conflicts,
    })
}

/// `git merge-tree --write-tree`: whether `ours` and `theirs` merge cleanly,
/// the conflicting paths, and the merged tree.
fn merge_tree(
    dir: &Path,
    ours: &str,
    theirs: &str,
) -> Result<(bool, Vec<String>, String), GitError> {
    let (code, out) = run(
        dir,
        &[],
        &[
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            "--allow-unrelated-histories",
            ours,
            theirs,
        ],
        &[],
        STEP_TIMEOUT,
        1024 * 1024,
        false,
    )?;
    let out = String::from_utf8_lossy(&out).into_owned();
    let mut lines = out.lines();
    let tree = lines.next().unwrap_or("").trim().to_string();
    match code {
        0 => Ok((true, Vec::new(), tree)),
        1 => {
            let mut conflicts: Vec<String> = lines
                .map(str::to_string)
                .filter(|l| !l.is_empty())
                .collect();
            conflicts.dedup();
            conflicts.truncate(200);
            Ok((false, conflicts, tree))
        }
        _ => Err(GitError::Failed("git merge-tree failed".to_string())),
    }
}

/// The commits revision `revision` adds to `target`, oldest first, at most
/// [`MAX_COMMITS`].
///
/// # Errors
/// As [`state`].
pub fn commits(
    root: &Path,
    name: &str,
    number: u32,
    revision: u32,
    target: &str,
) -> Result<Vec<CommitRow>, GitError> {
    check_numbers(number, revision)?;
    let dir = target_dir(root, name)?;
    let head = resolve(&dir, &revision_ref(number, revision))
        .ok_or_else(|| GitError::NotFound("no such revision".to_string()))?;
    let target_sha = resolve(&dir, &branch_ref(target)?)
        .ok_or_else(|| GitError::NotFound("no such target branch".to_string()))?;
    let max = MAX_COMMITS.to_string();
    let (_, out) = run(
        &dir,
        &[],
        &[
            "log",
            "--reverse",
            "--no-color",
            "--format=%H%x1f%h%x1f%an%x1f%at%x1f%s%x1e",
            "-n",
            &max,
            &format!("{target_sha}..{head}"),
            "--",
        ],
        &[],
        STEP_TIMEOUT,
        1024 * 1024,
        true,
    )?;
    Ok(String::from_utf8_lossy(&out)
        .split('\x1e')
        .filter_map(|rec| {
            let f: Vec<&str> = rec.trim_start_matches('\n').split('\x1f').collect();
            (f.len() == 5 && f[0].len() >= 40).then(|| CommitRow {
                sha: f[0].to_string(),
                short: f[1].to_string(),
                author: f[2].to_string(),
                ts: f[3].parse().unwrap_or(0),
                subject: f[4].to_string(),
            })
        })
        .collect())
}

/// The diff of revision `revision`: against its merge base with `target`, or
/// with `since`, against revision `since` (what changed since then). Returns
/// the text, cut at [`MAX_DIFF`], and whether it was cut.
///
/// # Errors
/// As [`state`].
pub fn diff(
    root: &Path,
    name: &str,
    number: u32,
    revision: u32,
    target: &str,
    since: Option<u32>,
) -> Result<(String, bool), GitError> {
    check_numbers(number, revision)?;
    let dir = target_dir(root, name)?;
    let head = resolve(&dir, &revision_ref(number, revision))
        .ok_or_else(|| GitError::NotFound("no such revision".to_string()))?;
    let from = match since {
        Some(k) => {
            check_numbers(number, k)?;
            resolve(&dir, &revision_ref(number, k))
                .ok_or_else(|| GitError::NotFound("no such revision".to_string()))?
        }
        None => {
            let target_sha = resolve(&dir, &branch_ref(target)?)
                .ok_or_else(|| GitError::NotFound("no such target branch".to_string()))?;
            let (code, out) = run(
                &dir,
                &[],
                &["merge-base", &target_sha, &head],
                &[],
                STEP_TIMEOUT,
                4096,
                false,
            )?;
            if code == 0 {
                text(&out)
            } else {
                // unrelated histories: everything is new
                "4b825dc642cb6eb9a060e54bf8d69288fbee4904".to_string()
            }
        }
    };
    let (_, out) = run(
        &dir,
        &[],
        &[
            "diff",
            "--no-color",
            "--no-ext-diff",
            "-M",
            &from,
            &head,
            "--",
        ],
        &[],
        STEP_TIMEOUT,
        MAX_DIFF + 1,
        false,
    )?;
    let truncated = out.len() > MAX_DIFF;
    let mut t = String::from_utf8_lossy(&out[..out.len().min(MAX_DIFF)]).into_owned();
    if truncated {
        while t.ends_with('\u{fffd}') {
            t.pop();
        }
    }
    Ok((t, truncated))
}

/// Keep a name or address fit for a commit header: no control characters or
/// angle brackets, at most 100 characters.
fn header_safe(s: &str, fallback: &str) -> String {
    let spaced: String = s
        .chars()
        .filter(|c| *c != '<' && *c != '>')
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let t: String = spaced
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(100)
        .collect();
    if t.is_empty() {
        fallback.to_string()
    } else {
        t
    }
}

/// Merge revision `revision` of patch `number` into `target`, provided the
/// revision still is `expected_head` and the target still is
/// `expected_target` (what the reviewer saw). Returns the target's new
/// commit.
///
/// # Errors
/// [`GitError::BadRequest`] when the revision or the target moved, the merge
/// conflicts, or a fast-forward isn't possible; otherwise as [`state`].
#[allow(clippy::too_many_arguments)]
pub fn merge(
    root: &Path,
    name: &str,
    number: u32,
    revision: u32,
    target: &str,
    expected_head: &str,
    expected_target: &str,
    method: Method,
    who: &Signature,
) -> Result<String, GitError> {
    let st = state(root, name, number, revision, target)?;
    let dir = target_dir(root, name)?;
    if st.head != expected_head {
        return Err(GitError::BadRequest(
            "the patch changed since it was reviewed".to_string(),
        ));
    }
    if st.target != expected_target {
        return Err(GitError::BadRequest(
            "the target branch moved: look at the patch again".to_string(),
        ));
    }
    if st.ahead == 0 {
        return Err(GitError::BadRequest(
            "the patch adds nothing: it is already in".to_string(),
        ));
    }
    let new = match method {
        Method::FastForward => {
            if st.merge_base != st.target {
                return Err(GitError::BadRequest(
                    "the target branch has moved on: a fast-forward is not possible".to_string(),
                ));
            }
            st.head.clone()
        }
        Method::Merge => {
            let (clean, _, tree) = merge_tree(&dir, &st.target, &st.head)?;
            if !clean {
                return Err(GitError::BadRequest(
                    "the patch conflicts with the target branch".to_string(),
                ));
            }
            let name_s = header_safe(&who.name, "forge");
            let email_s = header_safe(&who.email, "forge@localhost");
            let message: String = who
                .message
                .chars()
                .filter(|c| *c == '\n' || !c.is_control())
                .take(MAX_MESSAGE)
                .collect();
            let message = if message.trim().is_empty() {
                format!("Merge patch #{number}")
            } else {
                message
            };
            let env = [
                ("GIT_AUTHOR_NAME", name_s.as_str()),
                ("GIT_AUTHOR_EMAIL", email_s.as_str()),
                ("GIT_COMMITTER_NAME", name_s.as_str()),
                ("GIT_COMMITTER_EMAIL", email_s.as_str()),
            ];
            let (_, out) = run(
                &dir,
                &[],
                &[
                    "commit-tree",
                    &tree,
                    "-p",
                    &st.target,
                    "-p",
                    &st.head,
                    "-m",
                    &message,
                ],
                &env,
                STEP_TIMEOUT,
                4096,
                true,
            )?;
            text(&out)
        }
    };
    if new.len() < 40 || !new.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GitError::Failed("git made no commit".to_string()));
    }
    let reason = format!("merge patch #{number} revision {revision}");
    run(
        &dir,
        &[],
        &[
            "update-ref",
            "-m",
            &reason,
            &branch_ref(target)?,
            &new,
            &st.target,
        ],
        &[],
        STEP_TIMEOUT,
        4096,
        true,
    )
    .map_err(|_| {
        GitError::BadRequest("the target branch moved: look at the patch again".to_string())
    })?;
    Ok(new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_names() {
        assert!(valid_branch("main"));
        assert!(valid_branch("feature/x-1"));
        for bad in [
            "",
            "-x",
            "refs/heads/main",
            "a..b",
            "a:b",
            "x.lock",
            "a b",
            "a@{1}",
        ] {
            assert!(!valid_branch(bad), "{bad}");
        }
        assert!(!valid_branch(&"a".repeat(201)));
    }

    #[test]
    fn numbers_and_refs() {
        assert_eq!(revision_ref(3, 2), "refs/patches/3/2");
        assert!(check_numbers(1, 1).is_ok());
        assert!(check_numbers(0, 1).is_err());
        assert!(check_numbers(1, 0).is_err());
        assert!(check_numbers(MAX_NUMBER + 1, 1).is_err());
    }

    #[test]
    fn commit_headers_are_cleaned() {
        assert_eq!(header_safe("Ash <x>\n", "f"), "Ash x");
        assert_eq!(header_safe(" \t", "forge"), "forge");
        assert_eq!(header_safe(&"n".repeat(300), "f").len(), 100);
    }
}

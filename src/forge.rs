//! The forge: pushes over HTTP, repositories the site creates, and pull
//! mirrors.
//!
//! Everything here is **off** unless the operator gives a forge secret
//! (`--forge-secret-file`): without one, gitweb stays the read-only server it
//! has always been and `receive-pack` is never run.
//!
//! # Who may push
//!
//! gitweb keeps no accounts. A push carries HTTP Basic credentials (a site
//! username and a push token made on the site); gitweb asks the site whether
//! they may push to that repository, by POSTing `repo`, `user` and `token` to
//! `--forge-auth-url` with the shared secret in `X-Forge-Secret`. A `200`
//! answer allows it (its body's first line is the account's canonical name);
//! anything else, or no answer, refuses. A yes is remembered for a minute, so
//! one push (an advertisement then a pack) asks once.
//!
//! After a push that changed refs, gitweb tells `--forge-hook-url` which refs
//! moved from what to what (in the background: the push does not wait), so
//! the site can fire webhooks.
//!
//! # The admin API
//!
//! `POST /_forge/<op>` with the secret in `X-Forge-Secret` and a form body:
//!
//! * `create`   `name`, `description`: a new empty bare repository
//! * `describe` `name`, `description`
//! * `delete`   `name`: only a repository the forge created or mirrors
//! * `mirror`   `name`, `url`, `description`: a pull mirror of `url`, fetched
//!   now and then every `--mirror-interval-minutes`
//! * `fetch`    `name`: fetch a mirror now
//! * `patchfetch`, `patchstate`, `patchcommits`, `patchdiff`, `patchmerge`:
//!   patches proposed to a repository, see [`crate::patches`]
//!
//! Each answers JSON. The site is the only caller: nginx exposes nothing but
//! the clone and push endpoints, and the secret guards the rest.
//!
//! # Safety
//!
//! * `receive-pack` runs with hooks off (`core.hooksPath=/dev/null`), object
//!   checks on (`receive.fsckObjects`), the hardened environment every other
//!   git call gets, a body cap and a deadline.
//! * Mirrors never push, and nobody pushes to a mirror. A mirror fetches only
//!   over http(s) (`protocol.allow=never` otherwise), through
//!   `--mirror-proxy` (Tor's SOCKS port on the server); without a proxy,
//!   mirrors are refused unless `--mirror-direct` says otherwise.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::gitcmd::{
    self, capture_capped, harden_env, own_process_group, valid_repo_name, GitError, GIT,
};

/// The marker file in a repository the forge created.
pub const OWNED_MARKER: &str = "forge-owned";
/// The marker file in a pull mirror; it holds the upstream address.
pub const MIRROR_MARKER: &str = "forge-mirror";
/// A mirror's last fetch: `<unix time> ok` or `<unix time> error: …`.
pub const MIRROR_STATUS: &str = "forge-mirror-status";

/// How long a yes from the site is remembered.
const AUTH_TTL: Duration = Duration::from_secs(60);
/// Longest a callback to the site may take.
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(5);
/// Cap on a callback's reply.
const CALLBACK_MAX_REPLY: usize = 64 * 1024;
/// Cap on `receive-pack`'s output (the status report, not a pack).
const RECEIVE_PACK_MAX_OUT: usize = 4 * 1024 * 1024;
/// Longest one mirror fetch may take.
const MIRROR_FETCH_TIMEOUT: Duration = Duration::from_secs(600);
/// Longest description stored.
const MAX_DESCRIPTION: usize = 500;

/// The forge's settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForgeConfig {
    /// The shared secret (16 bytes or more).
    pub secret: String,
    /// Where gitweb asks whether a push is allowed.
    pub auth_url: String,
    /// Where gitweb reports a push's ref updates ('' = nowhere).
    pub hook_url: String,
    /// The proxy mirrors fetch through, e.g. `socks5h://127.0.0.1:9050`.
    pub mirror_proxy: String,
    /// Allow mirrors without a proxy (development only).
    pub mirror_direct: bool,
}

/// One ref a push asked to move.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    /// The full ref name, `refs/heads/main`.
    pub name: String,
    /// The object it pointed at (40 zeros: it did not exist).
    pub before: String,
    /// The object it points at now (40 zeros: deleted).
    pub after: String,
}

/// The forge's runtime state: its settings and the remembered yeses.
#[derive(Debug)]
pub struct Forge {
    config: ForgeConfig,
    granted: Mutex<HashMap<String, (String, Instant)>>,
}

impl Forge {
    /// A forge with `config`. `None` when the secret is too short to be one.
    #[must_use]
    pub fn new(config: ForgeConfig) -> Option<Forge> {
        if config.secret.len() < 16 {
            return None;
        }
        Some(Forge {
            config,
            granted: Mutex::new(HashMap::new()),
        })
    }

    /// The settings.
    #[must_use]
    pub fn config(&self) -> &ForgeConfig {
        &self.config
    }

    /// True if `given` is the shared secret (compared in constant time).
    #[must_use]
    pub fn secret_ok(&self, given: Option<&str>) -> bool {
        let Some(given) = given else {
            return false;
        };
        let (a, b) = (given.as_bytes(), self.config.secret.as_bytes());
        let mut diff = a.len() ^ b.len();
        for i in 0..a.len().max(b.len()) {
            diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
        }
        diff == 0
    }

    /// The account allowed to push to `repo` with these Basic credentials, or
    /// `None`. Asks the site (see the module docs); a yes is remembered for a
    /// minute.
    pub fn authorize(&self, repo: &str, authorization: Option<&str>) -> Option<String> {
        let (user, token) = crate::auth::basic_credentials(authorization)?;
        if user.is_empty() || token.is_empty() || user.len() > 64 || token.len() > 256 {
            return None;
        }
        let key = format!("{repo}\0{user}\0{token}");
        if let Ok(mut map) = self.granted.lock() {
            map.retain(|_, (_, at)| at.elapsed() < AUTH_TTL);
            if let Some((who, _)) = map.get(&key) {
                return Some(who.clone());
            }
        }
        if self.config.auth_url.is_empty() {
            return None;
        }
        let body = form_encode(&[("repo", repo), ("user", &user), ("token", &token)]);
        let (status, reply) = http_post(
            &self.config.auth_url,
            &self.config.secret,
            "application/x-www-form-urlencoded",
            body.as_bytes(),
            CALLBACK_TIMEOUT,
        )
        .ok()?;
        if status != 200 {
            return None;
        }
        let first = String::from_utf8_lossy(&reply)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let who = if !first.is_empty()
            && first.len() <= 64
            && first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            first
        } else {
            user
        };
        if let Ok(mut map) = self.granted.lock() {
            map.insert(key, (who.clone(), Instant::now()));
        }
        Some(who)
    }

    /// Which of these managed repositories the site currently lists.
    pub fn public_dirs(&self, dirs: &[String]) -> std::collections::HashSet<String> {
        let mut public = std::collections::HashSet::new();
        for group in dirs.chunks(100) {
            let names = group.join(",");
            let body = form_encode(&[("op", "visibility"), ("repos", &names)]);
            if let Ok((200, reply)) = http_post(
                &self.config.auth_url,
                &self.config.secret,
                "application/x-www-form-urlencoded",
                body.as_bytes(),
                CALLBACK_TIMEOUT,
            ) {
                public.extend(
                    String::from_utf8_lossy(&reply)
                        .lines()
                        .filter(|name| group.iter().any(|dir| dir == name))
                        .map(str::to_owned),
                );
            }
        }
        public
    }

    /// Tell the site about a push, in the background.
    pub fn notify(&self, repo: &str, user: &str, updates: &[RefUpdate]) {
        if self.config.hook_url.is_empty() || updates.is_empty() {
            return;
        }
        let rows: Vec<String> = updates
            .iter()
            .map(|u| {
                format!(
                    "{{\"ref\":{},\"before\":{},\"after\":{}}}",
                    json_str(&u.name),
                    json_str(&u.before),
                    json_str(&u.after)
                )
            })
            .collect();
        let body = format!(
            "{{\"repo\":{},\"user\":{},\"updates\":[{}]}}",
            json_str(repo),
            json_str(user),
            rows.join(",")
        );
        let url = self.config.hook_url.clone();
        let secret = self.config.secret.clone();
        thread::spawn(move || {
            let _ = http_post(
                &url,
                &secret,
                "application/json",
                body.as_bytes(),
                CALLBACK_TIMEOUT,
            );
        });
    }
}

// --------------------------------------------------------------------------- //
// receive-pack
// --------------------------------------------------------------------------- //

/// `-c` settings for every `receive-pack`.
const RECEIVE_PACK_CONFIG: &[&str] = &[
    "-c",
    "safe.directory=*",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "receive.fsckObjects=true",
    "-c",
    "receive.advertisePushOptions=false",
    "-c",
    "receive.denyCurrentBranch=refuse",
    "-c",
    "transfer.advertiseSID=false",
];

fn receive_pack_cmd(repo: &Path, advertise: bool) -> Command {
    let mut cmd = Command::new(GIT);
    cmd.args(RECEIVE_PACK_CONFIG);
    cmd.arg("receive-pack").arg("--stateless-rpc");
    if advertise {
        cmd.arg("--advertise-refs");
    }
    cmd.arg("--").arg(repo.as_os_str());
    harden_env(&mut cmd, None);
    own_process_group(&mut cmd);
    cmd
}

/// The ref advertisement for `info/refs?service=git-receive-pack`.
///
/// # Errors
/// [`GitError::Failed`] if git fails, times out or says nothing.
pub fn receive_pack_advertise(repo: &Path, timeout: Duration) -> Result<Vec<u8>, GitError> {
    let mut cmd = receive_pack_cmd(repo, true);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = gitcmd::spawn(cmd)?;
    let cap = capture_capped(&mut child, gitcmd::UPLOAD_PACK_ADVERTISE_MAX_BYTES, timeout);
    if cap.timed_out || cap.out.is_empty() {
        return Err(GitError::Failed(
            "git receive-pack (advertise) failed".to_string(),
        ));
    }
    Ok(cap.out)
}

/// Run one push: `payload` (the commands and the pack) into `receive-pack`,
/// its status report back.
///
/// # Errors
/// [`GitError::Failed`] if git cannot run or overruns `timeout`.
pub fn receive_pack(repo: &Path, payload: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, GitError> {
    let mut cmd = receive_pack_cmd(repo, false);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = gitcmd::spawn(cmd)?;
    if let Some(mut stdin) = child.stdin.take() {
        thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
        });
    }
    let cap = capture_capped(&mut child, RECEIVE_PACK_MAX_OUT, timeout);
    if cap.timed_out {
        return Err(GitError::Failed("git receive-pack timed out".to_string()));
    }
    Ok(cap.out)
}

/// The ref updates a push request asks for: its pkt-lines up to the first
/// flush, `<old> <new> <ref>`, the first one followed by `\0` and the
/// client's capabilities.
#[must_use]
pub fn parse_commands(payload: &[u8]) -> Vec<RefUpdate> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 4 <= payload.len() {
        let Some(len) = std::str::from_utf8(&payload[at..at + 4])
            .ok()
            .and_then(|h| usize::from_str_radix(h, 16).ok())
        else {
            break;
        };
        if len == 0 {
            break; // flush: the pack follows
        }
        if len < 4 || at + len > payload.len() {
            break;
        }
        let line = &payload[at + 4..at + len];
        at += len;
        let line = line.split(|b| *b == 0).next().unwrap_or(&[]);
        let text = String::from_utf8_lossy(line);
        let mut parts = text.trim_end_matches('\n').splitn(3, ' ');
        let (Some(before), Some(after), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let hex =
            |s: &str| (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
        if hex(before) && hex(after) && name.starts_with("refs/") && !name.contains(['\n', '\r']) {
            out.push(RefUpdate {
                name: name.to_string(),
                before: before.to_string(),
                after: after.to_string(),
            });
        }
    }
    out
}

/// Every ref of a repository and the object it points at.
#[must_use]
pub fn ref_values(repo: &Path) -> HashMap<String, String> {
    let mut cmd = Command::new(GIT);
    cmd.arg("-c")
        .arg("safe.directory=*")
        .arg("-C")
        .arg(repo.as_os_str())
        .arg("for-each-ref")
        .arg("--format=%(refname) %(objectname)");
    harden_env(&mut cmd, None);
    own_process_group(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let Ok(mut child) = gitcmd::spawn(cmd) else {
        return HashMap::new();
    };
    let cap = capture_capped(&mut child, 16 * 1024 * 1024, Duration::from_secs(30));
    String::from_utf8_lossy(&cap.out)
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(r, o)| (r.to_string(), o.to_string()))
        .collect()
}

/// The refs a push actually moved: of the refs it asked for, those whose value
/// changed between `before` and `after` (a refused update is left out).
#[must_use]
pub fn moved_refs(
    asked: &[RefUpdate],
    before: &HashMap<String, String>,
    after: &HashMap<String, String>,
) -> Vec<RefUpdate> {
    const ZERO: &str = "0000000000000000000000000000000000000000";
    asked
        .iter()
        .filter_map(|u| {
            let was = before
                .get(&u.name)
                .cloned()
                .unwrap_or_else(|| ZERO.to_string());
            let now = after
                .get(&u.name)
                .cloned()
                .unwrap_or_else(|| ZERO.to_string());
            (was != now).then(|| RefUpdate {
                name: u.name.clone(),
                before: was,
                after: now,
            })
        })
        .collect()
}

// --------------------------------------------------------------------------- //
// Repositories the forge manages
// --------------------------------------------------------------------------- //

/// A name the forge accepts for a new repository: gitweb's charset, at most 100
/// bytes, not starting with `.`, `-` or `_` (so it cannot shadow `_forge`).
#[must_use]
pub fn valid_new_name(name: &str) -> bool {
    valid_repo_name(name)
        && name.len() <= 100
        && !name.starts_with(['.', '_', '-'])
        && !name.contains("..")
}

fn repo_dir(root: &Path, name: &str) -> Result<PathBuf, GitError> {
    if !valid_new_name(name) {
        return Err(GitError::BadRequest("invalid repository name".to_string()));
    }
    Ok(root.join(name))
}

fn run_plain(args: &[&std::ffi::OsStr], timeout: Duration) -> Result<(), GitError> {
    let mut cmd = Command::new(GIT);
    cmd.arg("-c").arg("safe.directory=*").args(args);
    harden_env(&mut cmd, None);
    own_process_group(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = gitcmd::spawn(cmd)?;
    let cap = capture_capped(&mut child, 1024 * 1024, timeout);
    if cap.timed_out {
        return Err(GitError::Failed("git timed out".to_string()));
    }
    if cap.code != 0 {
        let err = String::from_utf8_lossy(&cap.err);
        return Err(GitError::Failed(
            err.lines()
                .last()
                .unwrap_or("git failed")
                .trim()
                .to_string(),
        ));
    }
    Ok(())
}

fn write_description(dir: &Path, description: &str) -> Result<(), GitError> {
    let text: String = description
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DESCRIPTION)
        .collect();
    std::fs::write(dir.join("description"), format!("{}\n", text.trim()))
        .map_err(|e| GitError::Failed(format!("cannot write the description: {e}")))
}

/// Create an empty bare repository `name` under `root`.
///
/// # Errors
/// [`GitError::BadRequest`] for a bad or taken name, [`GitError::Failed`] if
/// git fails.
pub fn create(root: &Path, name: &str, description: &str) -> Result<(), GitError> {
    let dir = repo_dir(root, name)?;
    if dir.exists() {
        return Err(GitError::BadRequest(
            "that repository already exists".to_string(),
        ));
    }
    std::fs::create_dir(&dir)
        .map_err(|e| GitError::Failed(format!("cannot reserve repository: {e}")))?;
    std::fs::write(dir.join(OWNED_MARKER), "")
        .map_err(|e| GitError::Failed(format!("cannot mark the repository: {e}")))?;
    run_plain(
        &[
            "init".as_ref(),
            "--quiet".as_ref(),
            "--bare".as_ref(),
            "--initial-branch=main".as_ref(),
            "--".as_ref(),
            dir.as_os_str(),
        ],
        Duration::from_secs(30),
    )?;
    // Fresh repositories carry sample hooks; hooks never run here, but nothing
    // that could run belongs in a repository the site manages.
    let _ = std::fs::remove_dir_all(dir.join("hooks"));

    write_description(&dir, description)
}

/// Set a managed repository's description.
///
/// # Errors
/// [`GitError::NotFound`] for a repository the forge does not manage.
pub fn describe(root: &Path, name: &str, description: &str) -> Result<(), GitError> {
    let dir = managed(root, name)?;
    write_description(&dir, description)
}

/// Delete a repository the forge created or mirrors (never one an operator
/// copied in by hand).
///
/// # Errors
/// [`GitError::NotFound`] for any other repository.
pub fn delete(root: &Path, name: &str) -> Result<(), GitError> {
    let dir = managed(root, name)?;
    std::fs::remove_dir_all(&dir).map_err(|e| GitError::Failed(format!("cannot delete: {e}")))
}

/// The directory of a repository the forge manages.
pub(crate) fn managed(root: &Path, name: &str) -> Result<PathBuf, GitError> {
    let dir = repo_dir(root, name)?;
    let real = std::fs::canonicalize(&dir)
        .map_err(|_| GitError::NotFound("no such repository".to_string()))?;
    let root_real = std::fs::canonicalize(root)
        .map_err(|_| GitError::NotFound("no such repository".to_string()))?;
    if real.parent() != Some(root_real.as_path())
        || !(real.join(OWNED_MARKER).is_file() || real.join(MIRROR_MARKER).is_file())
    {
        return Err(GitError::NotFound("no such repository".to_string()));
    }
    Ok(real)
}

/// True for a pull mirror (nobody pushes to one).
#[must_use]
pub fn is_mirror(repo: &Path) -> bool {
    repo.join(MIRROR_MARKER).is_file()
}

/// An upstream address a mirror may fetch: http(s), no whitespace or control
/// characters, at most 512 bytes. Without a proxy (`direct`), an address
/// naming this machine or a private network is refused as well.
#[must_use]
pub fn valid_mirror_url(url: &str, direct: bool) -> bool {
    if url.is_empty() || url.len() > 512 || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(h) = host_port.strip_prefix('[') {
        h.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return false;
    }
    if direct && private_host(host) {
        return false;
    }
    true
}

fn private_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
            }
        };
    }
    false
}

/// Set up a pull mirror of `url` as `name`; the first fetch runs in the
/// background.
///
/// # Errors
/// [`GitError::BadRequest`] for a bad name or address, or when mirrors need a
/// proxy and none is set.
pub fn mirror(
    root: &Path,
    name: &str,
    url: &str,
    description: &str,
    config: &ForgeConfig,
) -> Result<(), GitError> {
    if config.mirror_proxy.is_empty() && !config.mirror_direct {
        return Err(GitError::BadRequest(
            "mirrors are off: gitweb has no --mirror-proxy".to_string(),
        ));
    }
    if !valid_mirror_url(url, config.mirror_proxy.is_empty()) {
        return Err(GitError::BadRequest("invalid upstream address".to_string()));
    }
    let dir = repo_dir(root, name)?;
    if dir.exists() {
        return Err(GitError::BadRequest(
            "that repository already exists".to_string(),
        ));
    }
    std::fs::create_dir(&dir)
        .map_err(|e| GitError::Failed(format!("cannot reserve repository: {e}")))?;
    std::fs::write(dir.join(MIRROR_MARKER), format!("{url}\n"))
        .map_err(|e| GitError::Failed(format!("cannot mark the mirror: {e}")))?;
    run_plain(
        &[
            "init".as_ref(),
            "--quiet".as_ref(),
            "--bare".as_ref(),
            "--".as_ref(),
            dir.as_os_str(),
        ],
        Duration::from_secs(30),
    )?;
    let _ = std::fs::remove_dir_all(dir.join("hooks"));
    let set = |key: &str, value: &str| {
        run_plain(
            &[
                "-C".as_ref(),
                dir.as_os_str(),
                "config".as_ref(),
                key.as_ref(),
                value.as_ref(),
            ],
            Duration::from_secs(10),
        )
    };
    set("remote.origin.url", url)?;
    set("remote.origin.fetch", "+refs/*:refs/*")?;
    set("remote.origin.mirror", "true")?;

    write_description(&dir, description)?;
    let proxy = config.mirror_proxy.clone();
    thread::spawn(move || {
        fetch_mirror(&dir, &proxy);
    });
    Ok(())
}

/// Fetch a mirror now, in the background.
///
/// # Errors
/// [`GitError::NotFound`] for anything but a mirror.
pub fn fetch_now(root: &Path, name: &str, config: &ForgeConfig) -> Result<(), GitError> {
    let dir = managed(root, name)?;
    if !is_mirror(&dir) {
        return Err(GitError::NotFound("not a mirror".to_string()));
    }
    let proxy = config.mirror_proxy.clone();
    thread::spawn(move || {
        fetch_mirror(&dir, &proxy);
    });
    Ok(())
}

/// Fetch one mirror (blocking), recording the outcome in its status file.
pub fn fetch_mirror(dir: &Path, proxy: &str) -> bool {
    let proxy_arg = format!("http.proxy={proxy}");
    let mut args: Vec<&std::ffi::OsStr> = vec![
        "-c".as_ref(),
        "protocol.allow=never".as_ref(),
        "-c".as_ref(),
        "protocol.http.allow=always".as_ref(),
        "-c".as_ref(),
        "protocol.https.allow=always".as_ref(),
        "-c".as_ref(),
        "http.followRedirects=false".as_ref(),
        "-c".as_ref(),
        "credential.helper=".as_ref(),
        "-c".as_ref(),
        "core.askPass=".as_ref(),
        "-c".as_ref(),
        "core.hooksPath=/dev/null".as_ref(),
    ];
    if !proxy.is_empty() {
        args.push("-c".as_ref());
        args.push(proxy_arg.as_ref());
    }
    args.extend([
        "-C".as_ref(),
        dir.as_os_str(),
        "fetch".as_ref(),
        "--quiet".as_ref(),
        "--prune".as_ref(),
        "origin".as_ref(),
    ]);
    let result = run_plain(&args, MIRROR_FETCH_TIMEOUT);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let status = match &result {
        Ok(()) => format!("{now} ok\n"),
        Err(e) => format!("{now} error: {}\n", e.message().replace('\n', " ")),
    };
    let _ = std::fs::write(dir.join(MIRROR_STATUS), status);
    result.is_ok()
}

/// Fetch every mirror under `root`, one after another, every `interval`.
/// Never returns; run it on a thread of its own.
pub fn refresh_mirrors_forever(root: &Path, proxy: &str, interval: Duration) {
    loop {
        thread::sleep(interval);
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            if is_mirror(&dir) {
                fetch_mirror(&dir, proxy);
            }
        }
    }
}

/// A mirror's upstream address and last fetch (`<unix time> ok|error: …`).
#[must_use]
pub fn mirror_info(repo: &Path) -> Option<(String, String)> {
    let url = std::fs::read_to_string(repo.join(MIRROR_MARKER)).ok()?;
    let status = std::fs::read_to_string(repo.join(MIRROR_STATUS)).unwrap_or_default();
    Some((url.trim().to_string(), status.trim().to_string()))
}

// --------------------------------------------------------------------------- //
// A small HTTP client, for the callbacks to the site
// --------------------------------------------------------------------------- //

/// POST `body` to an `http://` address with the forge secret, and return the
/// status and the (de-chunked) reply. Plain HTTP only: the site is on the
/// same machine.
///
/// # Errors
/// A message for a bad address, a connection failure or a malformed reply.
pub fn http_post(
    url: &str,
    secret: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// callbacks are supported".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("bad callback address".to_string());
    }
    let with_port = if authority
        .rsplit(':')
        .next()
        .is_some_and(|p| p.parse::<u16>().is_ok())
        && !authority.ends_with(']')
    {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let addr = with_port
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {authority}: {e}"))?
        .next()
        .ok_or_else(|| format!("cannot resolve {authority}"))?;
    let mut sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: gitweb-forge\r\n\
         Content-Type: {content_type}\r\nContent-Length: {}\r\nX-Forge-Secret: {secret}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    sock.write_all(body).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() > deadline {
            return Err("callback timed out".to_string());
        }
        match sock.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > CALLBACK_MAX_REPLY + 16 * 1024 {
                    break;
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed reply".to_string())?;
    let head_block = &raw[..split];
    let body = &raw[split + 4..];
    let status_line = head_block.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let (_, status, _) = crawlcore::http::parse_status_line(status_line).map_err(|e| e.0)?;
    let headers = crawlcore::http::parse_headers(head_block);
    let chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if chunked {
        crawlcore::http::decode_chunked(body, CALLBACK_MAX_REPLY)
            .map(|(b, _)| b)
            .map_err(|e| e.0)?
    } else {
        body[..body.len().min(CALLBACK_MAX_REPLY)].to_vec()
    };
    Ok((status, body))
}

/// `application/x-www-form-urlencoded`.
#[must_use]
pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn json_str(s: &str) -> String {
    crate::server::json_str_pub(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(s: &str) -> Vec<u8> {
        let mut v = format!("{:04x}", s.len() + 4).into_bytes();
        v.extend_from_slice(s.as_bytes());
        v
    }

    #[test]
    fn push_commands_are_read_up_to_the_flush() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let z = "0".repeat(40);
        let mut p = pkt(&format!(
            "{a} {b} refs/heads/main\0report-status side-band-64k\n"
        ));
        p.extend(pkt(&format!("{z} {b} refs/tags/v1\n")));
        p.extend(pkt(&format!("{a} {z} refs/heads/old\n")));
        p.extend(b"0000PACK....");
        let c = parse_commands(&p);
        assert_eq!(c.len(), 3);
        assert_eq!(
            c[0],
            RefUpdate {
                name: "refs/heads/main".into(),
                before: a.clone(),
                after: b.clone()
            }
        );
        assert_eq!(c[1].name, "refs/tags/v1");
        assert_eq!(c[2].after, z);
    }

    #[test]
    fn junk_commands_are_skipped() {
        let mut p = pkt("not a command\n");
        p.extend(pkt(&format!(
            "{} {} HEAD\n",
            "a".repeat(40),
            "b".repeat(40)
        )));
        p.extend(pkt(&format!(
            "{} {} refs/heads/x\n",
            "g".repeat(40),
            "b".repeat(40)
        )));
        p.extend(b"zzzz");
        assert!(parse_commands(&p).is_empty());
        assert!(parse_commands(b"").is_empty());
        assert!(parse_commands(b"00").is_empty());
        assert!(parse_commands(b"ffff").is_empty());
    }

    #[test]
    fn only_refs_that_moved_are_reported() {
        let asked = vec![
            RefUpdate {
                name: "refs/heads/main".into(),
                before: "1".repeat(40),
                after: "2".repeat(40),
            },
            RefUpdate {
                name: "refs/heads/refused".into(),
                before: "1".repeat(40),
                after: "3".repeat(40),
            },
            RefUpdate {
                name: "refs/heads/new".into(),
                before: "0".repeat(40),
                after: "4".repeat(40),
            },
        ];
        let before: HashMap<String, String> = [
            ("refs/heads/main".to_string(), "1".repeat(40)),
            ("refs/heads/refused".to_string(), "1".repeat(40)),
        ]
        .into();
        let after: HashMap<String, String> = [
            ("refs/heads/main".to_string(), "2".repeat(40)),
            ("refs/heads/refused".to_string(), "1".repeat(40)),
            ("refs/heads/new".to_string(), "4".repeat(40)),
        ]
        .into();
        let moved = moved_refs(&asked, &before, &after);
        assert_eq!(moved.len(), 2);
        assert_eq!(moved[0].name, "refs/heads/main");
        assert_eq!(moved[1].before, "0".repeat(40));
    }

    #[test]
    fn new_names_stay_in_the_charset_and_off_the_api() {
        for ok in ["proj", "alice.proj", "a-b_c.d", "x1"] {
            assert!(valid_new_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "_forge",
            ".git",
            "-x",
            "a/b",
            "a b",
            "a..b",
            &"x".repeat(101),
        ] {
            assert!(!valid_new_name(bad), "{bad}");
        }
    }

    #[test]
    fn mirror_addresses_are_http_and_not_local_without_a_proxy() {
        assert!(valid_mirror_url("https://github.com/a/b.git", true));
        assert!(valid_mirror_url("http://abc.onion/repo", false));
        for bad in [
            "file:///etc",
            "ext::sh -c x",
            "git://h/r",
            "ssh://h/r",
            "https://",
            "https://a b/",
            "--upload-pack=x",
        ] {
            assert!(!valid_mirror_url(bad, false), "{bad}");
        }
        for local in [
            "http://127.0.0.1/r",
            "http://localhost:8801/r",
            "http://10.0.0.5/r",
            "http://[::1]/r",
            "http://u@192.168.1.1/r",
        ] {
            assert!(!valid_mirror_url(local, true), "{local}");
            assert!(valid_mirror_url(local, false), "{local} via a proxy");
        }
    }

    #[test]
    fn the_secret_is_compared_whole() {
        let f = Forge::new(ForgeConfig {
            secret: "0123456789abcdef".into(),
            ..ForgeConfig::default()
        })
        .unwrap();
        assert!(f.secret_ok(Some("0123456789abcdef")));
        assert!(!f.secret_ok(Some("0123456789abcde")));
        assert!(!f.secret_ok(Some("0123456789abcdefg")));
        assert!(!f.secret_ok(None));
        assert!(Forge::new(ForgeConfig {
            secret: "short".into(),
            ..ForgeConfig::default()
        })
        .is_none());
    }

    #[test]
    fn form_encoding_escapes_everything_but_unreserved() {
        assert_eq!(
            form_encode(&[("a", "b c&d=é"), ("x", "-_.~")]),
            "a=b%20c%26d%3D%C3%A9&x=-_.~"
        );
    }
}

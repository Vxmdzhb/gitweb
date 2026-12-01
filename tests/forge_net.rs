//! The forge over loopback: a stand-in for the site answers the push check
//! and records push notices, and real `git push`, `git clone` and mirror
//! fetches run against gitweb.
//!
//! Covered: the admin API refuses a wrong secret and creates, describes and
//! deletes repositories; a push with the right token lands and the site is
//! told which refs moved; a wrong token, no token, or the forge being off all
//! refuse; a repository the forge did not create cannot be deleted; nobody
//! pushes to a mirror, and a mirror fetches what upstream has; `search.json`
//! finds the pushed code, and only in the repositories asked for.
#![cfg(feature = "net")]

use std::io::{Read, Write};
use std::net::TcpListener as StdListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gitweb::server::{serve, Config, Server};
use tokio::net::TcpListener;

const SECRET: &str = "forge-secret-0123456789";

fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gitweb-forge-{tag}-{}-{nanos}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// What the stand-in site saw.
#[derive(Default)]
struct Seen {
    auth: Vec<String>,
    hooks: Vec<String>,
}

/// A one-thread HTTP server playing the site: `/auth` says yes to user
/// `alice` with token `tok` (answering the canonical name `alice`) when the
/// secret is right; `/hook` records the body.
fn fake_site() -> (u16, Arc<Mutex<Seen>>) {
    let listener = StdListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let s2 = Arc::clone(&seen);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            conn.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            while let Ok(n) = conn.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(at) = text.find("\r\n\r\n") {
                    let len = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= at + 4 + len {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            let secret_ok = head
                .lines()
                .any(|l| l == format!("X-Forge-Secret: {SECRET}"));
            let reply = if head.starts_with("POST /auth ") {
                s2.lock().unwrap().auth.push(body.to_string());
                let fields: Vec<&str> = body.split('&').collect();
                if secret_ok && fields.contains(&"op=visibility") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nalice.proj\n"
                        .to_string()
                } else if secret_ok
                    && fields.contains(&"user=alice")
                    && fields.contains(&"token=tok")
                {
                    // Chunked, as PHP behind nginx often answers.
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nalice\n\r\n0\r\n\r\n".to_string()
                } else {
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno"
                        .to_string()
                }
            } else if head.starts_with("POST /hook ") {
                if secret_ok {
                    s2.lock().unwrap().hooks.push(body.to_string());
                }
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            let _ = conn.write_all(reply.as_bytes());
        }
    });
    (port, seen)
}

async fn spawn(config: Config) -> u16 {
    let server = Server::new(config).expect("server");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, Arc::new(server)));
    port
}

fn git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .args([
            "-c",
            "http.proxy=",
            "-c",
            "credential.helper=",
            "-c",
            "core.askPass=",
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@example.org",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .current_dir(dir)
        .env("HOME", "/nonexistent")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env_remove("SSH_ASKPASS")
        .output()
        .expect("run git")
}

/// POST a form to the admin API; `(status, body)`.
fn admin(port: u16, op: &str, secret: &str, form: &str) -> (u16, String) {
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let req = format!(
        "POST /_forge/{op} HTTP/1.1\r\nHost: x\r\nX-Forge-Secret: {secret}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    );
    sock.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    sock.read_to_string(&mut out).unwrap();
    let status = out
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = out
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn http_get(port: u16, path: &str) -> String {
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let mut out = String::new();
    sock.read_to_string(&mut out).unwrap();
    out
}

fn forge_config(root: &Path, site: u16, secret_file: &Path) -> Config {
    Config {
        verbose: false,
        forge_secret_file: secret_file.display().to_string(),
        forge_auth_url: format!("http://127.0.0.1:{site}/auth"),
        forge_hook_url: format!("http://127.0.0.1:{site}/hook"),
        mirror_direct: true,
        mirror_interval_minutes: 0,
        ..Config::new(root)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_create_mirror_and_search() {
    let base = temp_dir("all");
    let root = base.join("repos");
    std::fs::create_dir_all(&root).unwrap();
    let secret_file = base.join("secret");
    std::fs::write(&secret_file, format!("# the forge secret\n{SECRET}\n")).unwrap();
    let (site, seen) = fake_site();
    let port = spawn(forge_config(&root, site, &secret_file)).await;

    // The admin API.
    let (code, _) = admin(port, "create", "wrong-secret-0123456789", "name=alice.proj");
    assert_eq!(code, 403, "a wrong secret is refused");
    assert!(!root.join("alice.proj").exists());
    let (code, body) = admin(
        port,
        "create",
        SECRET,
        "name=alice.proj&description=Alice%27s+project",
    );
    assert_eq!(code, 200, "{body}");
    assert!(root.join("alice.proj/forge-owned").is_file());
    assert!(!root.join("alice.proj/hooks").exists(), "no sample hooks");
    let (code, _) = admin(port, "create", SECRET, "name=alice.proj");
    assert_eq!(code, 400, "a taken name is refused");
    let (code, _) = admin(port, "create", SECRET, "name=_forge");
    assert_eq!(code, 400, "a name that would shadow the API is refused");
    let (code, _) = admin(
        port,
        "describe",
        SECRET,
        "name=alice.proj&description=Renamed",
    );
    assert_eq!(code, 200);
    assert_eq!(
        std::fs::read_to_string(root.join("alice.proj/description")).unwrap(),
        "Renamed\n"
    );

    // A push with the right token.
    let work = base.join("work");
    std::fs::create_dir_all(&work).unwrap();
    assert!(git(&work, &["init", "-q"]).status.success());
    std::fs::write(work.join("hello.txt"), "a needle in a haystack\n").unwrap();
    assert!(git(&work, &["add", "."]).status.success());
    assert!(git(&work, &["commit", "-qm", "first"]).status.success());
    let good = format!("http://alice:tok@127.0.0.1:{port}/alice.proj");
    let out = git(&work, &["push", "-q", &good, "main"]);
    assert!(
        out.status.success(),
        "push: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = git(&work, &["rev-parse", "HEAD"]);
    let head = String::from_utf8_lossy(&head.stdout).trim().to_string();
    let landed = git(&root.join("alice.proj"), &["rev-parse", "refs/heads/main"]);
    assert_eq!(String::from_utf8_lossy(&landed.stdout).trim(), head);

    // The site heard about it (in the background: give it a moment).
    let mut hooks = Vec::new();
    for _ in 0..50 {
        hooks = seen.lock().unwrap().hooks.clone();
        if !hooks.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(hooks.len(), 1, "one push, one notice");
    assert!(hooks[0].contains("\"repo\":\"alice.proj\""), "{}", hooks[0]);
    assert!(hooks[0].contains("\"user\":\"alice\""));
    assert!(hooks[0].contains(&format!(
        "\"ref\":\"refs/heads/main\",\"before\":\"{}\",\"after\":\"{head}\"",
        "0".repeat(40)
    )));

    // Wrong token, no token: refused, nothing changes.
    std::fs::write(work.join("hello.txt"), "changed\n").unwrap();
    git(&work, &["commit", "-qam", "second"]);
    let bad = format!("http://alice:nope@127.0.0.1:{port}/alice.proj");
    assert!(!git(&work, &["push", "-q", &bad, "main"]).status.success());
    let anon = format!("http://127.0.0.1:{port}/alice.proj");
    assert!(!git(&work, &["push", "-q", &anon, "main"]).status.success());
    let still = git(&root.join("alice.proj"), &["rev-parse", "refs/heads/main"]);
    assert_eq!(String::from_utf8_lossy(&still.stdout).trim(), head);
    assert!(seen
        .lock()
        .unwrap()
        .auth
        .iter()
        .any(|b| b.contains("token=nope")));

    // Anyone can clone it.
    let clone = base.join("clone");
    let out = git(&base, &["clone", "-q", &anon, clone.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(clone.join("hello.txt")).unwrap(),
        "a needle in a haystack\n"
    );

    // A managed repository absent from the site's public list remains readable by name.
    assert_eq!(admin(port, "create", SECRET, "name=bob.unlisted").0, 200);
    assert!(!http_get(port, "/").contains("bob.unlisted"));
    assert!(!http_get(port, "/repos.json").contains("bob.unlisted"));
    assert!(http_get(port, "/bob.unlisted/summary.json").starts_with("HTTP/1.1 200"));
    assert!(!admin(port, "listedrepos", SECRET, "public=alice.proj")
        .1
        .contains("bob.unlisted"));
    let hidden = http_get(port, "/search.json?q=needle&repos=bob.unlisted");
    assert!(hidden.contains("\"searched\":0"), "{hidden}");

    // Code search across repositories.
    let found = http_get(port, "/search.json?q=needle");
    assert!(found.contains("\"repo\":\"alice.proj\""), "{found}");
    assert!(
        found.contains("\"path\":\"hello.txt\",\"line\":1"),
        "{found}"
    );
    let elsewhere = http_get(port, "/search.json?q=needle&repos=other");
    assert!(elsewhere.contains("\"results\":[]"), "{elsewhere}");

    // A mirror: a local upstream is refused through the API without a proxy…
    let (code, _) = admin(
        port,
        "mirror",
        SECRET,
        &format!("name=mirror&url=http%3A%2F%2F127.0.0.1%3A{port}%2Falice.proj"),
    );
    assert_eq!(
        code, 400,
        "a mirror of this machine without a proxy is refused"
    );
    // …so set one up by hand to exercise the fetch itself.
    let m = root.join("mirror");
    assert!(git(&base, &["init", "-q", "--bare", m.to_str().unwrap()])
        .status
        .success());
    git(&m, &["config", "remote.origin.url", &anon]);
    git(&m, &["config", "remote.origin.fetch", "+refs/*:refs/*"]);
    std::fs::write(m.join("forge-mirror"), format!("{anon}\n")).unwrap();
    assert!(gitweb::forge::fetch_mirror(&m, ""), "the mirror fetches");
    let mirrored = git(&m, &["rev-parse", "refs/heads/main"]);
    assert_eq!(String::from_utf8_lossy(&mirrored.stdout).trim(), head);
    assert!(std::fs::read_to_string(m.join("forge-mirror-status"))
        .unwrap()
        .ends_with("ok\n"));
    let (code, info) = admin(port, "info", SECRET, "name=mirror");
    assert_eq!(code, 200);
    assert!(
        info.contains("\"mirror_status\":\"") && info.contains(" ok\""),
        "{info}"
    );
    // Nobody pushes to a mirror, not even with a good token.
    let to_mirror = format!("http://alice:tok@127.0.0.1:{port}/mirror");
    assert!(!git(&work, &["push", "-q", &to_mirror, "main"])
        .status
        .success());

    // Deleting: only what the forge manages.
    assert!(git(
        &base,
        &[
            "init",
            "-q",
            "--bare",
            root.join("byhand.git").to_str().unwrap()
        ]
    )
    .status
    .success());
    let (code, _) = admin(port, "delete", SECRET, "name=byhand.git");
    assert_eq!(code, 404, "a repository copied in by hand is never deleted");
    assert!(root.join("byhand.git").exists());
    let (code, _) = admin(port, "delete", SECRET, "name=alice.proj");
    assert_eq!(code, 200);
    assert!(!root.join("alice.proj").exists());
    let (code, _) = admin(port, "delete", SECRET, "name=..%2Frepos");
    assert_eq!(code, 400);

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_forge_push_and_the_api_are_off() {
    let base = temp_dir("off");
    let root = base.join("repos");
    std::fs::create_dir_all(&root).unwrap();
    assert!(git(
        &base,
        &["init", "-q", "--bare", root.join("r.git").to_str().unwrap()]
    )
    .status
    .success());
    let port = spawn(Config {
        verbose: false,
        ..Config::new(&root)
    })
    .await;
    let (code, _) = admin(port, "create", SECRET, "name=x");
    assert_eq!(code, 404);
    let adv = http_get(port, "/r.git/info/refs?service=git-receive-pack");
    assert!(adv.starts_with("HTTP/1.1 403"), "{adv}");
    let work = base.join("w");
    std::fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-q"]);
    std::fs::write(work.join("f"), "x").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-qm", "x"]);
    let url = format!("http://alice:tok@127.0.0.1:{port}/r.git");
    assert!(!git(&work, &["push", "-q", &url, "main"]).status.success());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_short_secret_refuses_to_start() {
    let base = temp_dir("short");
    let secret = base.join("s");
    std::fs::write(&secret, "short\n").unwrap();
    let err = Server::new(Config {
        forge_secret_file: secret.display().to_string(),
        ..Config::new(&base)
    })
    .unwrap_err();
    assert!(err.contains("at least 16"), "{err}");
    let _ = std::fs::remove_dir_all(&base);
}

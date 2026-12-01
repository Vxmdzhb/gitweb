//! Patches through the forge's admin API, over loopback: fetching a branch
//! of another repository as revisions, where a revision stands, its commits
//! and diffs (against the target and against an earlier revision), conflicts,
//! and merging with a merge commit or a fast-forward only while nothing has
//! moved.
#![cfg(feature = "net")]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use gitweb::server::{serve, Config, Server};
use tokio::net::TcpListener;

const SECRET: &str = "forge-secret-0123456789";

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gitweb-patches-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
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
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn admin(port: u16, op: &str, form: &str) -> (u16, String) {
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let req = format!(
        "POST /_forge/{op} HTTP/1.1\r\nHost: x\r\nX-Forge-Secret: {SECRET}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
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

/// The string value of `"key":"…"` in a flat JSON answer.
fn field(json: &str, key: &str) -> String {
    let pat = format!("\"{key}\":\"");
    json.split_once(&pat)
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(v, _)| v.to_string())
        .unwrap_or_default()
}

fn commit_file(work: &Path, file: &str, text: &str, msg: &str) {
    std::fs::write(work.join(file), text).unwrap();
    git(work, &["add", file]);
    git(work, &["commit", "-q", "-m", msg]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_and_merge_a_patch() {
    let base = temp_dir("all");
    let root = base.join("repos");
    std::fs::create_dir_all(&root).unwrap();
    let secret_file = base.join("secret");
    std::fs::write(&secret_file, format!("{SECRET}\n")).unwrap();
    let config = Config {
        verbose: false,
        forge_secret_file: secret_file.display().to_string(),
        forge_auth_url: "http://127.0.0.1:9/auth".to_string(),
        mirror_interval_minutes: 0,
        ..Config::new(&root)
    };
    let server = Server::new(config).expect("server");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, Arc::new(server)));

    // alice.proj with one commit; bob.proj, bob's copy, with a feature branch
    for name in ["alice.proj", "bob.proj"] {
        assert_eq!(admin(port, "create", &format!("name={name}")).0, 200);
    }
    let work = base.join("work");
    std::fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-q"]);
    commit_file(&work, "README", "hello\nworld\n", "Start");
    let alice = root.join("alice.proj");
    let bob = root.join("bob.proj");
    git(&work, &["push", "-q", alice.to_str().unwrap(), "main"]);
    git(&work, &["checkout", "-q", "-b", "feature"]);
    commit_file(&work, "NOTES", "first note\n", "Add notes");
    git(&work, &["push", "-q", bob.to_str().unwrap(), "feature"]);
    let target0 = git(&alice, &["rev-parse", "main"]);

    let q = "name=alice.proj&number=1&target=main";
    // revision 1
    let (code, body) = admin(
        port,
        "patchfetch",
        &format!("{q}&revision=1&from=bob.proj&branch=feature"),
    );
    assert_eq!(code, 200, "{body}");
    let head1 = field(&body, "head");
    assert_eq!(head1, git(&work, &["rev-parse", "HEAD"]));
    assert_eq!(git(&alice, &["rev-parse", "refs/patches/1/1"]), head1);

    let (_, st) = admin(port, "patchstate", &format!("{q}&revision=1"));
    assert!(
        st.contains("\"ahead\":1,\"behind\":0,\"mergeable\":true,\"conflicts\":[]"),
        "{st}"
    );
    assert_eq!(field(&st, "merge_base"), target0);
    let (_, cs) = admin(port, "patchcommits", &format!("{q}&revision=1"));
    assert!(cs.contains("\"subject\":\"Add notes\""), "{cs}");
    let (_, d) = admin(port, "patchdiff", &format!("{q}&revision=1"));
    assert!(
        d.contains("+++ b/NOTES") && d.contains("+first note"),
        "{d}"
    );

    // revision 2: one more commit; the diff since 1 shows only it
    commit_file(&work, "NOTES", "first note\nsecond note\n", "More notes");
    git(&work, &["push", "-q", bob.to_str().unwrap(), "feature"]);
    let (_, body) = admin(
        port,
        "patchfetch",
        &format!("{q}&revision=2&from=bob.proj&branch=feature"),
    );
    let (_, retry) = admin(
        port,
        "patchfetch",
        &format!("{q}&revision=1&from=bob.proj&branch=feature"),
    );
    assert_eq!(field(&retry, "head"), head1);
    let head2 = field(&body, "head");
    assert_ne!(head1, head2);
    assert_eq!(
        git(&alice, &["rev-parse", "refs/patches/1/1"]),
        head1,
        "revision 1 stays"
    );
    let (_, d) = admin(port, "patchdiff", &format!("{q}&revision=2&since=1"));
    assert!(
        d.contains("+second note") && !d.contains("+first note"),
        "{d}"
    );

    // a fast-forward while nothing moved... but first a stale reviewer
    let (code, body) = admin(
        port,
        "patchmerge",
        &format!("{q}&revision=2&expected_head={head1}&expected_target={target0}&method=ff"),
    );
    assert_eq!(code, 400, "the reviewed revision is not the newest: {body}");

    // the target moves on: no fast-forward, a merge commit instead
    git(&work, &["checkout", "-q", "main"]);
    commit_file(&work, "OTHER", "x\n", "Other work");
    git(&work, &["push", "-q", alice.to_str().unwrap(), "main"]);
    let target1 = git(&alice, &["rev-parse", "main"]);
    let (_, st) = admin(port, "patchstate", &format!("{q}&revision=2"));
    assert!(
        st.contains("\"ahead\":2,\"behind\":1,\"mergeable\":true"),
        "{st}"
    );
    let (code, _) = admin(
        port,
        "patchmerge",
        &format!("{q}&revision=2&expected_head={head2}&expected_target={target1}&method=ff"),
    );
    assert_eq!(code, 400);
    let (code, _) = admin(
        port,
        "patchmerge",
        &format!("{q}&revision=2&expected_head={head2}&expected_target={target0}"),
    );
    assert_eq!(code, 400, "the target moved since the review");
    let (code, body) = admin(
        port,
        "patchmerge",
        &format!(
            "{q}&revision=2&expected_head={head2}&expected_target={target1}&author_name=Ash%0A%3Cx%3E&author_email=ash%40site&message=Merge+patch+%231%3A+notes"
        ),
    );
    assert_eq!(code, 200, "{body}");
    let merged = field(&body, "commit");
    assert_eq!(git(&alice, &["rev-parse", "main"]), merged);
    assert_eq!(
        git(&alice, &["log", "-1", "--format=%P|%an <%ae>|%s", &merged]),
        format!("{target1} {head2}|Ash x <ash@site>|Merge patch #1: notes")
    );
    let (_, st) = admin(port, "patchstate", &format!("{q}&revision=2"));
    assert!(
        st.contains("\"ahead\":0") && st.contains("\"mergeable\":null"),
        "{st}"
    );

    // patch 2 conflicts with what is now on main
    git(&work, &["checkout", "-q", "-b", "clash", &target0]);
    commit_file(&work, "OTHER", "y\n", "Clash");
    git(&work, &["push", "-q", bob.to_str().unwrap(), "clash"]);
    let q2 = "name=alice.proj&number=2&target=main";
    let (_, body) = admin(
        port,
        "patchfetch",
        &format!("{q2}&revision=1&from=bob.proj&branch=clash"),
    );
    let clash = field(&body, "head");
    let (_, st) = admin(port, "patchstate", &format!("{q2}&revision=1"));
    assert!(
        st.contains("\"mergeable\":false,\"conflicts\":[\"OTHER\"]"),
        "{st}"
    );
    let (code, body) = admin(
        port,
        "patchmerge",
        &format!("{q2}&revision=1&expected_head={clash}&expected_target={merged}"),
    );
    assert_eq!(code, 400, "{body}");
    assert_eq!(git(&alice, &["rev-parse", "main"]), merged, "nothing moved");

    // a branch of the target itself, fast-forwarded
    git(&work, &["fetch", "-q", alice.to_str().unwrap(), "main"]);
    git(&work, &["checkout", "-q", "-b", "tiny", &merged]);
    commit_file(&work, "TINY", "t\n", "Tiny");
    git(&work, &["push", "-q", alice.to_str().unwrap(), "tiny"]);
    let q3 = "name=alice.proj&number=3&target=main";
    let (_, body) = admin(
        port,
        "patchfetch",
        &format!("{q3}&revision=1&from=alice.proj&branch=tiny"),
    );
    let tiny = field(&body, "head");
    let (code, _) = admin(
        port,
        "patchmerge",
        &format!("{q3}&revision=1&expected_head={tiny}&expected_target={merged}&method=ff"),
    );
    assert_eq!(code, 200);
    assert_eq!(git(&alice, &["rev-parse", "main"]), tiny);

    // refusals
    for (form, why) in [
        (
            format!("{q}&revision=0&from=bob.proj&branch=feature"),
            "revision 0",
        ),
        (
            format!("{q}&revision=3&from=bob.proj&branch=-x"),
            "a branch like an option",
        ),
        (
            format!("{q}&revision=3&from=bob.proj&branch=refs/heads/x"),
            "a full ref",
        ),
        (
            format!("{q}&revision=3&from=..%2Fx&branch=feature"),
            "a path",
        ),
        (
            format!("{q}&revision=3&from=bob.proj&branch=missing"),
            "no such branch",
        ),
        (
            format!("{q}&revision=3&url=http://127.0.0.1:9/x.git&branch=main"),
            "no proxy, no addresses",
        ),
        (
            "name=nope&number=1&revision=1&from=bob.proj&branch=feature".to_string(),
            "no such target",
        ),
    ] {
        let (code, body) = admin(port, "patchfetch", &form);
        assert!(
            code == 400 || code == 404 || code == 500,
            "{why}: {code} {body}"
        );
        assert!(!body.contains("\"ok\":true"), "{why}");
    }
    // a repository copied in by hand takes no patches
    git(
        &base,
        &[
            "init",
            "-q",
            "--bare",
            root.join("byhand.git").to_str().unwrap(),
        ],
    );
    let (code, _) = admin(
        port,
        "patchfetch",
        "name=byhand.git&number=1&revision=1&from=bob.proj&branch=feature",
    );
    assert_eq!(code, 404);
    // and a wrong secret, nothing at all
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.write_all(b"POST /_forge/patchstate HTTP/1.1\r\nHost: x\r\nX-Forge-Secret: nope\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    sock.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");

    let _ = std::fs::remove_dir_all(&base);
}

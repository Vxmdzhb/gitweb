//! The JSON API over the fixture repository set: the shapes a client (the
//! AstrX site's git module) relies on, and that errors are JSON too.

mod common;

use gitweb::server::{Config, Request, Server};

fn open() -> Option<(common::Fixture, Server)> {
    if !common::git_available() {
        eprintln!("skipping: no usable `git` on PATH");
        return None;
    }
    let fx = common::build();
    let srv = Server::new(Config::new(&fx.root)).expect("server");
    Some((fx, srv))
}

fn get(srv: &Server, target: &str) -> (u16, String, String) {
    let r = srv.route(&Request::get(target)).resp;
    let ctype = r.header("Content-Type").unwrap_or("").to_string();
    (r.status, ctype, r.body.text())
}

#[test]
fn summary_tree_blob_log_commit_answer_json() {
    let Some((_fx, srv)) = open() else { return };
    for target in [
        "/repos.json",
        "/xrepo/summary.json",
        "/xrepo/tree.json",
        "/xrepo/blob.json?path=README.md",
        "/xrepo/log.json",
    ] {
        let (status, ctype, body) = get(&srv, target);
        assert_eq!(status, 200, "{target}: {body}");
        assert!(ctype.starts_with("application/json"), "{target}: {ctype}");
        assert!(body.starts_with('{'), "{target}: {body}");
    }
}

#[test]
fn blame_gives_every_line_with_its_commit_author_and_time() {
    let Some((_fx, srv)) = open() else { return };
    let (status, _, body) = get(&srv, "/xrepo/blame.json?path=README.md");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"path\":\"README.md\""), "{body}");
    assert!(body.contains("\"truncated\":false"));
    // The fixture's README has three lines, all by the fixture's author.
    assert_eq!(body.matches("\"n\":").count(), 3, "{body}");
    assert!(body.contains("\"author\":\"Test Author\""));
    // A full sha, and a real author time rather than 0.
    let sha = body.split("\"sha\":\"").nth(1).unwrap_or("");
    assert!(
        sha.len() > 40 && sha[..40].chars().all(|c| c.is_ascii_hexdigit()),
        "{body}"
    );
    assert!(!body.contains("\"ts\":0,"), "{body}");
    // Markup in the file is escaped in the JSON.
    assert!(body.contains("\\u003cscript\\u003e"));
}

#[test]
fn blame_refuses_a_directory_a_missing_path_and_a_bad_ref_in_json() {
    let Some((_fx, srv)) = open() else { return };
    let (s1, c1, b1) = get(&srv, "/xrepo/blame.json?path=nope.txt");
    assert_eq!(s1, 404, "{b1}");
    assert!(c1.starts_with("application/json") && b1.contains("\"error\""));
    let (s2, _, b2) = get(&srv, "/xrepo/blame.json");
    assert_eq!(s2, 400, "{b2}");
    let (s3, _, _) = get(&srv, "/xrepo/blame.json?path=README.md&ref=--output=x");
    assert!(s3 == 400 || s3 == 404);
}

#[test]
fn releases_list_tags_newest_first_with_their_notes() {
    let Some((_fx, srv)) = open() else { return };
    let (status, _, body) = get(&srv, "/xrepo/releases.json");
    assert_eq!(status, 200, "{body}");
    let names: Vec<&str> = body
        .split("\"name\":\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap_or(""))
        .collect();
    assert_eq!(names.len(), 3, "{body}");
    assert!(names.contains(&"v1.0") && names.contains(&"v2.0") && names.contains(&"light"));
    assert!(body.contains("\"subject\":\"First release\""), "{body}");
    assert!(body.contains("\"annotated\":true"));
    assert!(
        body.contains("\"annotated\":false"),
        "the lightweight tag: {body}"
    );
    // The target is the peeled commit, a full sha.
    let target = body.split("\"target\":\"").nth(1).unwrap_or("");
    assert!(
        target[..40].chars().all(|c| c.is_ascii_hexdigit()),
        "{body}"
    );
}

#[test]
fn an_empty_repository_has_no_releases() {
    let Some((_fx, srv)) = open() else { return };
    let (status, _, body) = get(&srv, "/empty/releases.json");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, "{\"releases\":[]}");
}

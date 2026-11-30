# gitweb

Read-only no-JS git web frontend: argv-only (never shell) git plumbing, repo/log/diff/tree/blob/refs views, releases, and a patch/mail archive.

Part of the [astrx suite](https://github.com/Vxmdzhb/astrx-suite): one of its engines. The suite repository assembles every engine into the single `astrx` binary (`astrx gitweb`) and deploys it.

## JSON API

Everything the pages show is also available as JSON, for a client that renders
it itself (the AstrX site's git module uses it):

    /repos.json                      every repository
    /<repo>/summary.json             default branch, branches, tags, latest commits, clone URL
    /<repo>/tree.json?ref=&path=     a directory, with its README as text
    /<repo>/blob.json?ref=&path=     one file as text (or binary: true)
    /<repo>/log.json?ref=&page=      a page of the log
    /<repo>/commit.json?id=          one commit with its diff
    /<repo>/blame.json?ref=&path=    who last changed each line, with the commit and its time
    /<repo>/releases.json            the newest tags, with the commit they point at and their notes

    /search.json?q=&repos=a,b        the literal q in every repository's default branch

It is read-only, takes the same validated refs and paths as the pages, and
answers errors as `{"error": "..."}`.

## The forge (optional)

`--forge-secret-file` turns on writing, for a site that keeps the accounts:

- **Push over HTTP.** A push carries a site username and a push token; gitweb
  asks the site (`--forge-auth-url`) whether they may push there, and after
  the push tells it which refs moved (`--forge-hook-url`), so it can fire
  webhooks. `receive-pack` runs with hooks off, object checks on, a size cap
  (`--push-max-body-mb`) and a deadline (`--push-timeout`).
- **An admin API** for the site, `POST /_forge/create|describe|delete|mirror|fetch|info`,
  guarded by the shared secret. It deletes only repositories it created or
  mirrors.
- **Pull mirrors**, fetched over http(s) only, through `--mirror-proxy` (Tor's
  SOCKS port, say), every `--mirror-interval-minutes`. Nobody pushes to a mirror.
- **Patches**: a branch of another repository on the server (or of an http(s)
  address, through the mirror proxy) proposed to one of the forge's
  repositories. Each update is fetched as a new revision,
  `refs/patches/<n>/<revision>`, so earlier ones stay readable. The site asks
  where a revision stands (ahead, behind, conflicting files), its commits, its
  diff against the target or against an earlier revision, and merges it
  (`/_forge/patchfetch|patchstate|patchcommits|patchdiff|patchmerge`). A merge
  builds the tree with `git merge-tree`, never a working tree, and moves the
  branch only if neither it nor the patch moved since the review.

Without the secret gitweb stays read-only and never runs `receive-pack`. Keep
`/_forge/` off the public internet: expose only the clone and push paths.

## Build

    cargo build --release --features net   # the `gitweb` binary
    cargo test --all-features

Features: `rand`, `net`. The default build uses the standard library only; `net` (and `rand`) add the suite's two vetted dependencies, tokio and getrandom. CI asserts the default build stays first-party.

## History

This repository was split out of https://github.com/Vxmdzhb/astrx-suite with the full history of its files, each followed back through its renames. The cross-check goldens are explained in [GOLDENS.md](GOLDENS.md).

## License

Released under the [Do Whatever License](LICENSE), with a code of conduct
in the same spirit: [CODE_OF_CONDUCT](CODE_OF_CONDUCT).

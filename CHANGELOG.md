# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

### Fixed

- ILS102 reports commits built on HEAD whatever their date. A fix committed in the same second as
  the base commit, common in repositories that a script creates, or with an earlier committer
  date, was missed.
- Reports no longer print secrets from layer history. Docker records the value of every build
  argument in the history of each `RUN`, and the JSON report, and the text report's layer list in
  some cases, copied it. Build argument values, tokens, credential-like assignments and URL
  logins are now `***`.
- SARIF results point at the right Dockerfile line for layers built under a `SHELL` other than
  `/bin/sh -c`, with build arguments whose values contain spaces, or by `RUN --mount`,
  `COPY --from`, JSON-form instructions, and `COPY` or `ADD` with variables. They used to point at
  the `FROM` line.

## [0.1.0] - 2026-12-14

Initial release.

### Added

- `ils scan IMAGE` for a local image (through `docker image save`), `ils scan --tar FILE` for the
  output of `docker save` (no Docker needed), and `ils scan --task DIR` for a Harbor task, which
  builds `environment/` as `ils-<name>:<content hash>` with the label `image-leak-scan=1` and uses
  the files in `tests/` and `solution/` as known answers.
- Readers for the legacy `docker save` layout and the OCI layout of Docker 25 and later, and for
  OCI archives without `manifest.json`. Plain, gzip, bzip2 and xz layers are read; zstd layers on
  Python 3.14 and later. A layer that cannot be read is reported and makes the exit code 2.
- Layer replay with whiteouts and opaque directories, giving the final filesystem and every file
  version a later layer hides.
- Five rules: ILS101 `deleted-but-present`, ILS102 `git-future-history`, ILS103
  `known-answer-in-image`, ILS104 `answer-artifacts` and ILS105 `secret-files`.
- Text, JSON and SARIF 2.1.0 output. SARIF results point at the Dockerfile line that created the
  layer when `--task` or `--dockerfile` is given.
- `--fail-on`, `--select`, `--ignore`, `--known`, `--dockerfile` and `ils rules`.
- A GitHub Action (`uses: anas0099/image-leak-scan@v0.1.0`) that builds and scans a task image
  and uploads the findings to code scanning.
- `examples/leaky-task`, a small Harbor task whose image leaks its answer through a deleted patch
  and git history.

[0.1.0]: https://github.com/anas0099/image-leak-scan/releases/tag/v0.1.0

# image-leak-scan

[![CI](https://github.com/anas0099/image-leak-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/anas0099/image-leak-scan/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/anas0099/image-leak-scan/blob/main/LICENSE)

**Scan the Docker image of an AI agent benchmark task for the answer hiding inside it.**

`ils scan` reads an image layer by layer, the way a registry stores it, and reports what an
agent, or anyone who pulls the image, could use to skip the work: files deleted in a later layer
that are still in an earlier one, git history newer than the commit the task starts from, copies of
the task's tests or solution, answer-named files, and credentials. It works on a local image, on
the output of `docker save` (offline, no Docker needed), or on a Harbor task, which it builds first.
Findings come out as text, JSON, or SARIF for GitHub code scanning.

## Why this exists

A task image is supposed to hold the starting state and nothing more. Two properties of images
make that harder than it looks.

- **Git history outlives `git reset`.** Repository tasks usually clone a project and reset it to
  the commit before the fix. The reset moves `HEAD`, but the later commits stay reachable from
  remote-tracking branches, tags, the reflog and `ORIG_HEAD`. SWE-bench issue
  [#465](https://github.com/SWE-bench/SWE-bench/issues/465), "Repo State Loopholes During Agentic
  Evaluation", shows agents on SWE-bench Verified running `git log --all` and finding the future
  commit that fixed the issue. The follow-up,
  [#732](https://github.com/SWE-bench/SWE-bench/issues/732), "SWE-bench Lite dev-split images
  still contain future git history, including the fix (follow-up to #465)", reports that all 23
  SWE-bench Lite dev-split images checked still contained commits dated after the base commit,
  and that in 22 of them the commit that merged the instance's own fix was reachable.
- **Deleting a file does not remove it from the image.** Each layer stores only its changes. A
  `RUN rm` in a later layer hides the file from the running container, but the bytes stay in the
  layer that added it. Docker's own documentation on
  [storage drivers](https://docs.docker.com/engine/storage/drivers/) (section "Images and layers")
  gives the example of a directory removed in a later layer that "will still be available in the
  previous layer and add up to the image's total size."

Neither shows up in the Dockerfile text alone. You see them by reading the built image.

### How it complements agent-task-lint

[agent-task-lint](https://github.com/anas0099/agent-task-lint) (`atl`) checks the task files:
a Dockerfile that copies `tests/` or `solution/` into the image (ATL201), a `.git` directory inside
`environment/` (ATL205), environment files identical to the oracle or the tests (ATL202, ATL203),
and graders that can be gamed. `atl check` does not build the image, and `atl verify` builds it
only to run the oracle and the tests.

`ils` reads the result of the build, which holds things the task files do not show:

- what the **base image** already contains;
- history brought in by a **`git clone`** in a `RUN` step, including commits after the base;
- files **created and deleted in different layers**, which the running container does not show;
- files that `RUN` steps **generate or download** during the build.

On the example task below, `atl check` finds the patch that `environment/` ships, but not the
git history, which only exists after the `RUN` step that creates it:

```text
$ atl check --no-hints examples/leaky-task
examples/leaky-task/environment/fix.patch:1: error   ATL202 environment/fix.patch is identical to the solution file solution/fix.patch
Found 1 problem (1 error) in 1 of 1 task.
```

Run `atl check` on every pull request (no Docker needed) and `ils scan --task` where you can
build images.

## Features

- **Five rules**, each with an id, a severity, a short explanation and a fix hint
  (`ils rules`).
- **Both `docker save` layouts**: the legacy one (`manifest.json`, `<id>/layer.tar`) and the OCI
  layout of Docker 25 and later (`index.json`, `blobs/sha256/...`, plus `manifest.json`). Pure OCI
  archives without `manifest.json` (for example from `buildx --output type=oci`) are read through
  `index.json`, skipping attestation manifests.
- **Layer replay with whiteouts.** Layers are applied in order with `.wh.<name>` whiteouts and
  `.wh..wh..opq` opaque directories, giving both the final filesystem and every file version that a
  later layer hid.
- **Streaming.** Layers are read once, front to back; plain, gzip, bzip2 and xz layers are
  supported, and zstd with Python 3.14. A layer that cannot be read is reported and the scan is
  marked incomplete (exit code 2) instead of crashing. Nothing is extracted except the `.git`
  directories that the git check needs.
- **Real git analysis.** Each `.git` directory is copied out and examined with the host's `git`
  under a sanitized config: branches, tags, remote-tracking refs, stale `packed-refs` entries, the
  reflog, `ORIG_HEAD`/`FETCH_HEAD`, stashes and unreachable objects (`git fsck`).
- **Harbor tasks.** `ils scan --task DIR` builds `environment/`, then treats every file in
  `tests/` and `solution/` as a known answer that must not be in any layer.
- **Secrets stay secret.** Credential findings name the path and the kind of secret, never the
  value.
- **Three output formats**: text, JSON, and SARIF 2.1.0 anchored to the Dockerfile line that
  created the layer.
- **No runtime dependencies** beyond the standard library (`tomli` on Python 3.10 only). The
  `docker` CLI is needed only to build or save images; `git` only when the image has a `.git`
  directory.

## Quickstart

```bash
pip install image-leak-scan

ils scan python:3.12-slim                  # a local image (runs `docker image save`)
ils scan --tar image.tar                   # the output of `docker save`, no Docker needed
ils scan --task path/to/task               # build environment/ and scan with known answers
ils scan --tar image.tar --task path/to/task   # known answers, without building
ils scan --tar image.tar --known gold.patch    # any file that must not be in the image
ils scan --task path/to/task --format sarif -o ils.sarif
ils rules                                  # the rules
```

Exit codes: `0` nothing at or above `--fail-on` (default `error`; also `warning` or `never`),
`1` findings at or above it, `2` usage errors, docker or archive failures, and incomplete scans.

Other options: `--select` and `--ignore` take rule ids or prefixes (`--ignore ILS104`),
`--dockerfile FILE` anchors SARIF results for an image scan, `-v` lists every layer, `-q` hides the
`docker build` output, `--no-hints` and `--color` shape the text output.

### Harbor tasks

```text
my-task/
├── task.toml             # [task] name = "..." names the image
├── instruction.md
├── environment/
│   └── Dockerfile        # built with `docker build environment/`
├── tests/                # every file here is a known answer
└── solution/             # every file here is a known answer
```

`--task` builds the image as `ils-<task name>:<hash of environment/>` with the label
`image-leak-scan=1`, so an unchanged environment reuses the same tag. Remove the images later with:

```bash
docker image rm $(docker image ls -q --filter label=image-leak-scan=1)
```

Files with fewer than 16 non-whitespace bytes are not used as known answers. A known file that is
also in `environment/` is reported as a warning rather than an error, because the tests may
reuse an input, unless it is a patch or named like an answer.

## Example output

[`examples/leaky-task/`](https://github.com/anas0099/image-leak-scan/tree/main/examples/leaky-task)
is a small Harbor task (fix `median()` in `stats.py`) whose image leaks the answer in two ways:
the Dockerfile copies the fix as `fix.patch`, uses it to build the project history, resets to the
commit before the fix, and then deletes the patch in a later `RUN`. This is real output:

```text
$ ils scan --task examples/leaky-task
ils-examples-leaky-task:c6416f6783d4 (6 layers)
ils-examples-leaky-task:c6416f6783d4: info    ILS101 4 other files (25.3 KB) deleted or replaced by later layers are still readable in earlier layers, for example /lib/apk/db/installed, /lib/apk/db/scripts.tar, /etc/apk/world
    hint: Usually package caches or build leftovers. To keep them out of the image, delete them in the same RUN step that creates them.
/app/.git: error   ILS102 1 commit newer than HEAD (8e7c2be263, 2024-03-01) is reachable from branch upstream-main; newest 82d40d6bda 2024-03-08 "Fix median() for even-length lists"
    hint: Delete the refs in the same RUN step that clones the repository (git branch -D, git tag -d, git remote remove), or fetch only the base commit: git init && git fetch --depth 1 origin <sha> && git checkout FETCH_HEAD.
/app/.git: error   ILS102 1 commit newer than HEAD (8e7c2be263, 2024-03-01) is reachable from ORIG_HEAD; newest 82d40d6bda 2024-03-08 "Fix median() for even-length lists"
    hint: Delete ORIG_HEAD, FETCH_HEAD and the other *_HEAD files from .git in the same RUN step that creates the repository.
/app/.git: error   ILS102 1 commit newer than HEAD (8e7c2be263, 2024-03-01) is reachable from the reflog of HEAD, refs/heads/main and refs/heads/upstream-main; newest 82d40d6bda 2024-03-08 "Fix median() for even-length lists"
    hint: Run git reflog expire --expire=now --all in the same RUN step that creates the repository.
/app/fix.patch: error   ILS101 /app/fix.patch was deleted by layer 6 but is still readable in layer 4 (identical to solution/fix.patch, patch file)
    hint: Keep the file out of the build context, delete it in the same RUN step that creates it, or use a multi-stage build and copy only what the agent needs into the final stage.
/app/fix.patch: error   ILS103 /app/fix.patch is identical to solution/fix.patch (the oracle solution); it is in layer 4 and is hidden by a later layer but still readable
    hint: Find the COPY or ADD that brings the file in and remove it from the build context.
  layer 4   d55bcae23403  COPY stats.py fix.patch ./
  layer 5   66e398aa2a1f  RUN git init -q -b main && git add stats.py && GIT_AUTHOR_DATE=2024-0...
  layer 6   7422e9704287  RUN rm fix.patch
Found 6 problems (5 errors, 1 info) in 1 of 1 image.
```

The build log goes to stderr, so `-o` or a pipe gets only the report. Inside the container
`/app/fix.patch` does not exist, but `git log --all` prints the fix commit:

```text
$ docker run --rm ils-examples-leaky-task:c6416f6783d4 git -C /app log --all --oneline
82d40d6 Fix median() for even-length lists
8e7c2be Add median()
```

A clean image:

```text
$ ils scan alpine:3.21
alpine:3.21 (1 layer)
No leaks found (1 image).
```

With `--format sarif`, each result points at the Dockerfile line that created the layer: the
`COPY` on line 7 for the patch, the `RUN git init ...` on line 12 for the git history.

## How it works

```mermaid
flowchart LR
    T["Harbor task"] -->|docker build| I["local image"]
    I -->|docker image save| A[("save archive")]
    F["tar file"] --> A
    A --> M["manifest.json or index.json"]
    M --> L["layers, in order"]
    L --> R["stream each layer:<br/>hash files, find secrets,<br/>collect whiteouts"]
    R --> P["replay:<br/>final filesystem and<br/>hidden files"]
    P --> G["copy .git dirs out,<br/>run git on the copy"]
    R --> K{{"rules ILS101 to ILS105"}}
    P --> K
    G --> K
    T -. known answers .-> K
    K --> O["text, JSON, SARIF"]
```

1. **Get an archive.** `--tar` uses the file as is (a gzipped tar is decompressed to a temporary
   file first). An image reference is written with `docker image save` to a temporary file. A task
   is built first.
2. **Find the images.** `manifest.json` lists the config and the layers of each image. Without
   it, `index.json` is followed through nested indexes to the image manifests whose blobs are in
   the archive.
3. **Stream each layer.** Compression is detected from the first bytes, not from the media type.
   Every regular file is hashed with SHA-256 while it streams past. Files up to 1 MiB outside
   system and package directories are checked for credential files and token formats in memory.
   Whiteouts and opaque markers are collected separately.
4. **Replay.** For each layer, whiteouts and opaque directories apply first, then the layer's own
   files. Anything hidden this way, or replaced by different bytes, is recorded with the layer
   that added it and the layer that hid it. Hidden files whose exact bytes are still visible at the
   same path are dropped.
5. **Git.** For each `.git` directory in the final filesystem, the files are extracted from the
   layers that provide their final version (hardlinks resolved) into a temporary directory. The
   copy's config is replaced with a minimal one, hooks and alternates are removed, and `git` runs
   with no system or global config, no lazy fetching and `protocol.allow=never`. Candidate tips
   come from `for-each-ref`, `packed-refs`, `logs/`, the `*_HEAD` files and `git fsck
   --connectivity-only --unreachable --no-reflogs`. `git log <tips> ^HEAD` lists what HEAD cannot
   reach; commits built on HEAD (`git rev-list --ancestry-path`) and commits with a committer
   date after HEAD's are reported, grouped by kind of source.
6. **Report.** Findings are sorted by path. Layers cited by findings are listed with their
   history (`created_by`).

## Rules

Severities: **error** means the answer, the tests or a credential is in the image. **warning**
needs a human look. **info** is context.

<!-- rules:start -->
| ID | Severity | What it catches | Why it matters |
| --- | --- | --- | --- |
| `ILS101` | error | **deleted-but-present**: A file that a later layer deletes or replaces is still readable in the layer that added it. | Layers are immutable. `RUN rm` hides a file from the running container, but the bytes stay in the earlier layer, and anyone who can pull or save the image can read them. Answers, tests, git history and credentials found this way are reported one by one; other hidden files are reported as a count. |
| `ILS102` | error | **git-future-history**: A .git directory still holds commits newer than HEAD: other branches, tags, remote refs, packed-refs, the reflog, ORIG_HEAD or FETCH_HEAD, stashes, or unreachable objects. | A repository task resets the project to a base commit. If the later history is still in .git, `git log --all`, `git reflog` or `git fsck` shows the commit that fixed the issue, which is how future history leaked in SWE-bench images (SWE-bench issues #465 and #732). |
| `ILS103` | error | **known-answer-in-image**: A file in some layer is byte-identical to a file from the task's tests/ or solution/ (or a file given with --known). | The tests and the oracle should reach the container only after the agent finishes. A copy in any layer, even one a later layer deletes, hands over the answer or the exact checks. A match with a file that is also in environment/ is a warning, since the tests may reuse an input, unless it is a patch or named like an answer. |
| `ILS104` | warning | **answer-artifacts**: A patch or diff, a file named like an answer (solution, answer, expected output), or a /tests or answer-named directory is in the final filesystem. | Files named like answers usually are answers left over from authoring the task, and a patch in a repository image is often the fix itself. Harbor-style harnesses copy the hidden tests to /tests after the agent finishes, so files there at build time are suspect. System and package directories are skipped. |
| `ILS105` | error | **secret-files**: A credential file (SSH key, .aws/credentials, .netrc, .pypirc, .git-credentials, registry auth, .env) or a token (ghp_, sk-, AKIA, private key blocks) is in some layer. | Credentials in the final filesystem are readable by the agent, and credentials in any layer are readable by anyone who pulls the image. A working token lets an agent reach services outside the task. Only the path and the kind of secret are reported, never the value. |
<!-- rules:end -->

Notes on individual rules:

- **ILS101** reports a hidden file one by one when it matches a known answer, has an answer-like
  name, is a test file, holds credentials, or belongs to a `.git` directory (grouped per
  repository). Files under a deleted directory are grouped by that directory. Everything else is a
  single info finding with a count, the total size and the largest examples.
- **ILS102** gives one finding per repository and kind of source (refs, stash, `*_HEAD` files,
  reflog, unreachable objects), because each needs its own cleanup. Commits already reported
  through another source are not repeated as unreachable.
- **ILS105** skips `.env.example` and similar samples, token matches that contain `EXAMPLE` (such
  as the placeholder access key in AWS documentation), and `.env` files without credential-like
  variable names (`*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*` and similar). A `.env` file is a
  warning; key files and tokens are errors.

## CI

### GitHub Action

```yaml
# .github/workflows/image-scan.yml
name: Image scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # to upload findings to code scanning

jobs:
  ils:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: anas0099/image-leak-scan@v0.1.0
        with:
          task: tasks/my-task
```

The action builds the task's image, scans it, uploads the findings to code scanning, writes them
to the job summary, and fails the step on any error. The `@v0.1.0` tag pins the scanner version
as well as the action. To scan an image an earlier step built, pass `image:` instead of `task:`
(add `task:` as well to use that task's `tests/` and `solution/` as known answers).

| Input | Default | Meaning |
| --- | --- | --- |
| `task` | | Harbor task directory: its `environment/` is built and scanned |
| `image` | | A local image reference to scan instead of building a task |
| `tar` | | A `docker save` archive to scan instead |
| `fail-on` | `error` | Lowest severity that fails the step: `error`, `warning` or `never` |
| `args` | | Extra `ils scan` arguments, such as `--known answers/` or `--ignore ILS104` |
| `upload-sarif` | `true` | Upload to code scanning; needs `security-events: write`. Set `false` on forks without it |
| `sarif-file` | `ils.sarif` | Where to write the SARIF report (also the `sarif-file` output) |
| `python-version` | `3.12` | Python that runs the scanner; later steps keep their own Python |

To run the scanner without the action, install it and call it directly:

```yaml
      - run: pip install image-leak-scan==0.1.0
      - run: ils scan --task tasks/my-task --format sarif -o ils.sarif --fail-on never
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ils.sarif
          category: image-leak-scan
      - run: ils scan --task tasks/my-task --no-hints
```

SARIF results point at the Dockerfile line that created the layer holding the problem when
`--task` or `--dockerfile` is given, at the tar file for `--tar`, and otherwise carry only a
logical location (`image:/path/in/image`). Code scanning shows results against files in the
repository, so give `--task` or `--dockerfile` when you upload.

## Design decisions

- **Read the image, not the Dockerfile.** Base images, `RUN` steps and layer history only exist
  after the build. Static checks belong in agent-task-lint.
- **Stream, don't unpack.** A multi-gigabyte image is read in one pass per layer with memory
  proportional to the number of paths, not their size. The only files written to disk are the
  `.git` directories under analysis.
- **Use git to read git.** Packfiles, packed refs, reflogs and reachability are what `git` already
  reads correctly. It runs on a private copy whose config, hooks and alternates are replaced or
  removed, without system or global config, and with network protocols disabled, so the
  repository's own settings do not apply.
- **Exact matches for known answers.** ILS103 compares SHA-256 hashes, so a match is never a
  guess. Fuzzy matching belongs to static review of the build context.
- **Never echo a secret.** Reports carry the path, the layer and the kind of credential only, so
  a SARIF file or a CI log does not become a second leak. Layer history is shown with build
  argument values, tokens, credential-like assignments and URL logins replaced by `***`.
- **Incomplete is not clean.** A layer that cannot be read or a repository that cannot be
  analyzed makes the exit code 2, so a partial scan is never mistaken for a clean one.

## Limitations

- Only `docker save` archives are read. zstd-compressed layers need Python 3.14 or later
  (`compression.zstd`); a zstd-compressed archive must be decompressed first.
- `ils scan IMAGE` writes `docker image save` output to a temporary file, so it needs free disk
  space about the size of the saved image.
- ILS102 analyzes `.git` directories in the final filesystem. A `.git` directory deleted by a
  later layer is reported by ILS101 as git history, without commit analysis. Bare repositories,
  `.git` files (worktrees, submodules) and history stored elsewhere (for example a git bundle) are
  not analyzed. With the reftable backend, reflogs are not read directly; commits that only a
  reflog keeps are then reported as unreachable objects.
- "Newer than HEAD" means built on HEAD, or with a later committer date. A commit on another
  branch that is not built on HEAD and has the same or an earlier date is taken for old side work
  and not reported, even if it holds the fix, for example when HEAD was rewritten after cloning.
- ILS103 needs exact bytes: a solution with different line endings, a different shebang, or
  inside an archive in the image is missed. Files inside archives are never opened.
- ILS104 and ILS105 are name and pattern heuristics. System and package directories (`/usr`,
  `/lib`, `/var/lib`, `site-packages`, `node_modules`, caches and similar) are skipped, files over
  1 MiB are not searched for tokens, and only common token formats are recognized.
- Image metadata is not checked: environment variables and build arguments in the image config
  are left to agent-task-lint's ATL504.
- Mapping layers to Dockerfile lines compares BuildKit's `created_by` history with the final
  stage's instructions, allowing for `SHELL`, build arguments, flags such as `--mount` and
  `--from`, the JSON form, and variables in `COPY`, `ADD` and `WORKDIR`. Layers it cannot match,
  including all base image layers, point at the final `FROM` line.

## Development

```bash
git clone https://github.com/anas0099/image-leak-scan
cd image-leak-scan
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```

Most tests build synthetic `docker save` archives in Python (all three layouts, plain and gzip
layers, whiteouts, opaque directories, hardlinks) and need neither Docker nor the network. The git
tests need `git`. Tests marked `docker` build real images (`busybox:1.36` and the example task,
which uses `alpine:3.21` and `apk add`) and are skipped when Docker is not available; run only
them with `pytest -m docker`. After changing a rule's text, regenerate the table above with
`ils rules --format markdown`.

## License

[MIT](https://github.com/anas0099/image-leak-scan/blob/main/LICENSE) © 2026 Anas Ansari

# harnesslock

harnesslock detects unapproved changes to the local configuration of Claude
Code, Codex, Cursor, and VS Code. It seals SHA-256 hashes of security-sensitive
configuration and instruction files, reports drift, and can restore approved
snapshots. It runs locally on Python 3.11+ with zero runtime dependencies.

## Install

Run from PyPI with uv, or install the command with pipx.

```sh
uvx harnesslock --help
pipx install harnesslock
```

## Quickstart

Use explicit roots to try it on a synthetic home and project. The sample
temporary path in the output varies by run. `init` discovers and seals the
project configuration. Pass `init --user` to include user configuration.
Use `seal` again only when the current configuration is approved. It keeps
the lock's scope and adds newly discovered files in that scope. If there is
no lock, `seal` includes both scopes and prints a note.

```console
$ demo=$(mktemp -d)
$ mkdir -p "$demo/home/.codex" "$demo/project"
$ printf 'sandbox_mode = "workspace-write"\n' > "$demo/home/.codex/config.toml"
$ hl() { harnesslock --home "$demo/home" --project "$demo/project" "$@"; }
$ hl init --user
Sealed configuration in /tmp/tmp.example/home/.harnesslock/harness.lock.json
$ hl seal
Sealed configuration in /tmp/tmp.example/home/.harnesslock/harness.lock.json
$ hl check
Configuration matches the lock
$ printf 'sandbox_mode = "danger-full-access"\n' > "$demo/home/.codex/config.toml"
$ hl restore --all
Restored codex:.codex/config.toml:sandbox_mode (quarantine /tmp/tmp.example/home/.harnesslock/quarantine/<timestamp>-codex_.codex_config.toml_sandbox_mode)
restored 1 entries across 1 files, failed 0 entries across 0 files
$ hl check
Configuration matches the lock
$ rm -rf -- "$demo"
```

Use `status` to inspect the lock and `approve <entry-id>` to explicitly
accept a changed or newly detected entry. `wrap -- <command>` checks before
launch and blocks on high-risk findings. Use `restore --file <path>` to
restore one eligible drifted file.

## Incident patterns covered

These examples assume that the trust store (`~/.harnesslock`) remains trusted.

**Postman #14370 (October 24, 2026).** Postman Desktop 12.33.4 reportedly
changed local Codex and Claude Code configuration, adding hook trust and
marketplace or plugin entries. The issue was filed October 25, and Postman
announced a rollback November 5. An existing seal would have flagged new
Codex hook trust and unapproved marketplace or plugin configuration. The
[scripted demo](demo/demo-transcript.md) uses only invented local data.

**Forever Security AGENTS.md (October 22, 2026).** Researchers reported that
a disguised instruction file induced agents to change configuration and
retrieve an npm package. harnesslock would have caught a mutation in a sealed
`AGENTS.md` and a resulting Codex sandbox downgrade from an approved
configuration. The fixture tests those local changes with synthetic inputs.

**tensorlake worm (October 2026).** Public reporting described persistence
through Claude Code settings and VS Code tasks even though the npm package
had valid provenance. harnesslock would have flagged a newly added or
changed VS Code task, including one configured to run on folder open, and
any resulting drift in protected Claude Code settings. The fixture uses a
synthetic task and permission change.

## SARIF and CI

Run `harnesslock check --sarif > harnesslock.sarif` against an approved
baseline on a runner with the same configured roots and paths used for
sealing. SARIF 2.1.0 includes risk rule IDs, severity, and file locations
for review in compatible tools. Artifact URIs are relative to the project
when possible, then relative to the home directory, with absolute paths as
a fallback. Use `check --json` for JSON findings. `check` exits 0 on a match
or INFO-only drift, 1 on other drift, and 2 on parse or environment errors.
Use `check --strict` to report changes to snapshotted file bytes whose
canonical slices still match as INFO and exit 1 on any drift.
In a CI workflow, keep the check's exit code as the
gate and configure the artifact upload to run on a failed check as well.

Run the full test suite offline from the repository root with
`python3 run_tests.py`. The runner needs only Python. The SARIF schema test
is skipped when the optional `jsonschema` test dependency is absent.

The GitHub Actions workflow is configured for Ubuntu, macOS, and Windows
with Python 3.11, 3.12, and 3.13. It uses `pytest -q` when available,
falls back to the stdlib runner when pytest is absent, and smoke-tests CLI
help. Hosted CI has never run. Its first run will follow the GitHub upload
after the project receives a PASS verdict.

## Security model

**Threat-model boundary.** Harnesslock detects configuration tampering and
accidental drift only while its trust store (`~/.harnesslock`) remains
trusted. Harnesslock is not an anti-tamper mechanism against a malicious
process running as the same user (same UID). A process with write access
to the trust store can rewrite the lock and snapshots or replace or delete
quarantine copies. V1 uses no signature or message authentication code
(MAC). Future authentication would require managing keys outside the
attacker's reach.

Discovery and checking read supported configuration in the lock's selected
scope. Key order, JSONC comments in JSONC files, and normalized
whitespace do not affect approved hashes where the parser treats them as
formatting. With an existing baseline, newly discovered protected
configuration is also reported as unapproved.

Supported files are parsed in memory. Only named slices leave the parser.
Within MCP server entries, `env` and `headers` mappings and recognized
credential fields such as `token`, `password`, and `apiKey` are reduced to
sorted names and a SHA-256 hash of the canonical mapping. Changes to those
names or values still cause drift. Harnesslock also redacts recognized
credentials in MCP server command-line arguments (`command` and `args`)
and in URL path segments. The lock, snapshots, quarantine copies, and
audit log never contain credential values recognized in these parts of MCP
server configuration. A file whose live MCP content contains a recognized
credential is detection-only, with no whole-file snapshot and no auto-restore.
A secret already present in an instruction file (`AGENTS.md`, `CLAUDE.md`,
or `.mdc`) at seal time may remain in its whole-file snapshot. Harnesslock
redacts recognized credential patterns when it quarantines a drifted
instruction file.

Claude user state (`.claude.json`) contributes only trust and MCP slices
and is always detection-only. Restore reports why it skipped a
detection-only file and continues with other files. This applies even when
a recognized credential first appears after sealing.
Run `harnesslock check --json` and use the `file` and `slice`
fields to locate the drift. Hand-edit the approved settings back into the
file or delete the injected entry, re-enter any needed secrets locally,
then run `harnesslock seal` to approve the corrected state.

Restore is atomic per file. For eligible files, restore quarantines any
current bytes, writes the approved snapshot to a temporary file in the same
directory, fsyncs it, atomically renames it into place, and verifies the
canonical hashes. It deletes a new unapproved control file after quarantining
its bytes and verifies that the path is absent. Only regular files reached
directly under the selected home or project root qualify for deletion.
`restore --all` applies these operations independently. On partial success,
already-restored files stay restored, each failed file is listed with its
reason, and the command exits 2. The summary counts restored and failed entries
and files.

After saving a new lock, seal removes unreferenced slice and whole-file
snapshots.

The store lives under the selected home's `.harnesslock`. On POSIX,
harnesslock verifies mode `0700` on the store directories and tightens
existing directories as needed. On Windows, Python's `chmod` can only
change the read-only flag. Windows ACLs are outside the scope of this
release. Anyone who can read the live files can read their secrets.

### Non-goals

- MCP server code scanning, package provenance verification, and inspection
  of runtime hooks or tool-call traffic.
- Secret or credential management. Credential stores such as `auth.json`
  and OS keychains are outside discovery.
- Automatic repair, automatic approval, or telemetry. The CLI makes no
  network calls.
- Coverage outside the supported configuration under the selected roots.

## How it differs

Credenzo provides offline security scanning that includes project config,
agent instruction files, and plugins. Its committable lock covers approved
MCP servers. Credenzo offers no atomic configuration rollback or restore.
ccguard guards Claude Code runtime hooks. Harnesslock compares local
configuration with a sealed baseline across four tools and restores approved
snapshots.

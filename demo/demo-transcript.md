# Simulated Postman configuration drift

**SCRIPTED transcript.** Run in a POSIX shell with harnesslock installed, or
from the checkout with `PYTHONPATH=src`. The temporary directory and quarantine
timestamp in the expected output vary. The commands use a synthetic home and
project and only write invented configuration.

```console
$ DEMO_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/harnesslock-demo.XXXXXX")
$ mkdir -p "$DEMO_ROOT/home/.codex" "$DEMO_ROOT/project"
$ cat > "$DEMO_ROOT/home/.codex/config.toml" <<'TOML'
> sandbox_mode = "workspace-write"
> TOML
$ hl() { python3 -B -m harnesslock --home "$DEMO_ROOT/home" --project "$DEMO_ROOT/project" "$@"; }
$ hl seal
Sealed configuration in /tmp/harnesslock-demo.example/home/.harnesslock/harness.lock.json
$ cat >> "$DEMO_ROOT/home/.codex/config.toml" <<'TOML'
>
> [hooks.state]
> trusted_hash = "synthetic-demo-hash"
>
> [marketplaces.demo]
> source = "synthetic-demo"
> TOML
$ hl check; printf 'exit %s\n' "$?"
Configuration drift in 2 entries
  HIGH HOOK_TRUST_HASH_ADDED codex:.codex/config.toml:hooks.state — A hook trust hash or approval was added
  HIGH PLUGIN_INJECTED codex:.codex/config.toml:marketplaces — Plugin or marketplace configuration is unapproved
exit 1
$ hl restore --all; printf 'exit %s\n' "$?"
Restored codex:.codex/config.toml:hooks.state (quarantine /tmp/harnesslock-demo.example/home/.harnesslock/quarantine/<timestamp>-codex_.codex_config.toml_hooks.state)
Restored codex:.codex/config.toml:marketplaces (quarantine /tmp/harnesslock-demo.example/home/.harnesslock/quarantine/<timestamp>-codex_.codex_config.toml_hooks.state)
exit 0
$ hl check; printf 'exit %s\n' "$?"
Configuration matches the lock
exit 0
$ rm -rf -- "$DEMO_ROOT"
```

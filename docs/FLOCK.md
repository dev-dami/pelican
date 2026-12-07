# flock

flock is a set of things built on top of pelican so that AI helpers can work,
and be watched, inside pelican sandboxes. It lives in this repo in four places:

| Part | Where | What it is |
| --- | --- | --- |
| Runtime | `src/flock/rt` | a single-threaded fiber runtime: fibers, channels, sleeping, child processes. `flock bench` runs 100,000 fibers. |
| Agent layer | `src/flock/agent` | the agent loop on that runtime: Anthropic and OpenAI-compatible model clients, a mock model, tools that act inside a sandbox, and a plan, do, review "factory" pipeline. |
| Desktop / computer use | `contrib/desktop` | `flock-desktop`: a headless sway desktop inside one instance, driven from the host (screenshots, cursor, clicks, keystrokes, launched apps, VNC view) and exposed as computer-use tools. See [contrib/desktop/README.md](../contrib/desktop/README.md). |
| Setup and SSH front door | `flock/` | `setup.sh` installs everything in one command; `flock-menu` is a plain-language menu that a restricted `helper` SSH login lands in, so nobody who logs in types a pelican command. See [flock/SETUP.md](../flock/SETUP.md). |

flock's runtime and agent layer do not depend on pelican's own code; they are
separate build targets in the same `build.zig`.

## Build and test

```sh
zig build                       # also installs zig-out/bin/flock (bench, run, factory-demo)
zig build test-flock            # runtime and agent tests
sh flock/tests/test_menu.sh     # menu and setup script tests (POSIX sh, no root)
zig build test                  # pelican's own unit tests
```

Needs zig 0.16, like the rest of the repo.

## Setup and the helper SSH front door

On a host where pelican is installed, as root:

```sh
sudo sh flock/setup.sh --desktop --ssh --ssh-key ~/.ssh/id_ed25519.pub
```

`setup.sh` finds the pelican tree it lives in (override with `PELICAN_SRC`),
builds or installs pelican if needed, creates the agent and desktop images,
installs `flock-menu` and the screen tools, and sets up a `helper` login whose
shell is the menu. `--dry-run` prints every step and changes nothing;
`--timings` prints how long each step took. Timings and limits are in
[flock/SETUP.md](../flock/SETUP.md), measured and labelled.

## Demos

Small, re-runnable write-ups under [examples/demos](../examples/demos):

- `untrusted`: hostile code (ptrace, mount, fork bomb, memory and disk fill,
  network, reading host secrets) run inside a pelican sandbox, with a result
  table and the script that produced it.
- `stable-hearts`: an agent in a sandbox builds a small web app with no API key
  inside it; includes sandbox proof (no network, own uid map) and screenshots.
- `live-show`: the real Claude Code TUI in a sandboxed desktop edited that app
  while an operator agent drove the screen. The scripts, prompts, a GIF and
  stills are included. The firefox bundle and raw recordings are not; the
  `vendor/bin/ff` wrapper expects them under `/workspace/vendor` in the sandbox.

Host paths and tokens appear only as placeholders. `gateway.py` reads a local
credentials file by design and is a demo, not a product.

## Status

Observed on one Ubuntu 24.04 host (kernel 6.8, pelican at isolation rung `full`):

- [observed] `zig build test-flock`: 39 passed, 1 skipped.
- [observed] `sh flock/tests/test_menu.sh`: 92 passed, 0 failed.
- [observed] the desktop end-to-end script, the three demos above, and a setup
  run with measured timings.

Not verified, or known limits:

- [untested] Non-Debian/Ubuntu hosts: setup knows apt package names only.
- [untested] Other agents through the menu: it starts Claude helpers; a stored
  OpenAI key is not yet used by it, and `key_env`/`base_url_env` is not wired up.
- [untested] A different-model visual judge of the live-show GIF and stills.
- [untested] A multi-thread CPU spin in the sandbox (only one core was used, to
  protect a shared host), so there is no CPU ceiling claim.
- Limit: a helper login may not forward ports, so a laptop sees a picture of the
  screen, not a live VNC view, unless the host owner opens it.
- Limit: the OAuth access token used by the demos expires in about 1.4 hours.
- Limit: Firefox's own sandbox is off inside the pelican sandbox (the yellow bar
  is expected); pelican is what contains it.

## Host-side changes needed to run it

- pelican daemon running at rung `full` (`pelican doctor`).
- For the screen: sway, grim, wtype, wayvnc and foot on the host (setup installs
  them with `--desktop`), plus `unix_sockets = true` and a memory-pressure
  setting in the pelican config, as described in `contrib/desktop/README.md`.
- For the SSH front door: sshd config for the `helper` group and a group
  named `pelican` as the login's main group; `setup.sh --ssh` does both.

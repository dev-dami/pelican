# flock

flock is the friendly layer on top of [pelican](../pelican): pelican gives every
AI helper its own sandbox, flock gives you one command to install it and one
plain-language menu to use it. Nobody who logs in ever types a pelican command.

## 30-second setup

On a fresh Ubuntu 22.04+ / Debian host, as root:

```sh
git clone <this repo> flock && cd flock
sudo sh setup.sh --ssh --ssh-key ~/.ssh/id_ed25519.pub
ssh helper@<host-ip>
```

That is the whole thing: the third command lands in the menu, and `1` starts
your first helper. `setup.sh` prints the `ssh` line for you at the end.

No SSH key at hand? Leave off `--ssh --ssh-key FILE`, and add them later.
Nervous? `sudo sh setup.sh --dry-run` prints every step and changes nothing.

## What each step does

The script runs ten steps in order, prints `==> <step>` with a timer for each,
and checks the state before it changes anything, so running it twice is boring:

| Step | What it does |
| --- | --- |
| This machine | Linux, kernel 6.5+, cgroup v2 mounted, root. Refuses early with the reason. |
| Small tools | `apt-get install -y --no-install-recommends busybox-static git ca-certificates`. `--desktop` adds `sway grim wtype wayvnc foot xkb-data fonts-dejavu-core`. |
| pelican program | Uses `/usr/local/bin/pelican` if it is there; else the copy in `$PELICAN_SRC/zig-out/bin`; else builds it (`zig build -Doptimize=ReleaseSafe`); else prints the release download recipe from pelican's `docs/INSTALL.md`. |
| Service | `sh $PELICAN_SRC/packaging/install.sh --start --binary …` — installs the binary, `/etc/pelican/pelican.toml`, the systemd unit, and starts it. Skipped when already installed. |
| Socket access | `pelican config set security.socket_group=pelican`, then `systemctl restart pelican`. The socket is opened once at start, so a reload is not enough: it is a restart, and anything mid-turn stops. |
| Toolbox | `pelican image create agent` (about 36 MiB, copied from the host). Skipped when the image exists. |
| Your AI key | Reads it from `--key-file FILE` or `$FLOCK_KEY`, else asks once (not echoed). Written to `/etc/pelican/secrets/<provider>.key`, mode 0600, root only: it never enters a sandbox. Then `pelican config set agents.creds.claude_api_key_file=…` (`openai` for `--provider openai`). Skipped when a key file is already there. |
| The menu | Installs `flock-menu` as `/usr/local/bin/flock-menu`. |
| The login | `useradd --create-home --shell /usr/local/bin/flock-menu helper`, `usermod -aG pelican helper`, and `--ssh-key FILE` goes into `/home/helper/.ssh/authorized_keys`. `--user NAME` picks another login. |
| The front door | Only with `--ssh`: writes `/etc/ssh/sshd_config.d/60-flock-helper.conf` (`Match User helper`, `ForceCommand /usr/local/bin/flock-menu`, no TCP/agent/stream/X11 forwarding, `PermitTunnel no`, `PermitOpen none`), then validates it with `sshd -t` and `sshd -T -C user=…`. If either objects, the file is removed (or the previous one restored) and the step fails loudly. |

Options: `--dry-run`, `--desktop`, `--ssh`, `--user NAME`, `--ssh-key FILE`,
`--key-file FILE`, `--provider claude|openai|deepseek`, `--host-ip IP`.
Environment: `FLOCK_KEY`, `PELICAN_SRC`, `FLOCK_HOST_IP`, `PELICAN`.

## The menu

`flock-menu` is what the `helper` login sees: eight numbered choices, no
pelican vocabulary anywhere, no way to reach a shell.

```
1) Start a new helper            pelican spawn helper-N --agent claude
2) Ask a helper something        pelican turn NAME "…" --wake
3) See what my helpers are doing pelican list --json
4) Watch a helper's screen       flock-desktop NAME (or an explanation when absent)
5) Let a helper rest             pelican hibernate NAME
6) Wake a helper                 pelican resume NAME
7) Say goodbye to a helper       pelican destroy NAME (asks first; "kept it" on anything but y)
8) Leave
```

Ctrl-C and Ctrl-Z are trapped: they print a line and return to the prompt. A
helper that cannot be reached, a failed turn, or a missing screen viewer all end
in one friendly sentence plus pelican's own message, never a stack trace.

## DeepSeek (or another OpenAI-shaped API)

`--provider deepseek` stores the key at `/etc/pelican/secrets/deepseek.key` and
appends this block to `/etc/pelican/pelican.toml` (between two `flock` markers,
rewritten on every run), then `pelican config reload`:

```toml
[secrets.deepseek]
file = "/etc/pelican/secrets/deepseek.key"
grant = ["*"]

[providers.deepseek]
preset = "openrouter"
upstream = "https://api.deepseek.com/v1"
calls = "openai-chat"
secret = "deepseek"
grant = ["*"]
```

`config set` cannot create `[providers.*]` tables, which is why that step edits
the file (atomically: rewritten, reloaded, and `die` if pelican refuses it).
Pointing an agent at that provider needs its own `[agents.<name>]` adapter with
`key_env`/`base_url_env`; that part is not wired up here and is untested.

## Uninstall

```sh
sudo rm -f /etc/ssh/sshd_config.d/60-flock-helper.conf && sudo systemctl reload ssh
sudo userdel -r helper
sudo rm -f /usr/local/bin/flock-menu
```

That leaves pelican and its helpers running: they are pelican's, not flock's.
To remove pelican too, use the copy of its installer:

```sh
sudo sh /usr/local/share/pelican/install.sh --uninstall          # keeps data and your config
sudo sh /usr/local/share/pelican/install.sh --uninstall --purge  # also config, group, run dir
```

`socket_group` has no "unset" through `pelican config set` (it is an optional
key, written by leaving it out): delete the `socket_group` line from
`/etc/pelican/pelican.toml` and `sudo systemctl restart pelican`.

## Tests

```sh
sh tests/test_menu.sh
```

Drives the menu against a stub `pelican` that logs its argv, asserts the exact
command for every entry, checks that no jargon reaches the screen and that no
shell is ever started, parses every script with `sh -n` (and `shellcheck -s sh`
when it is installed), and — as root, on a host where pelican is already
installed — runs `setup.sh --dry-run` and asserts the config file, the logins
and `sshd_config.d` are untouched.

## Limits

- Debian/Ubuntu package names only; the package step says so and stops.
- The agent image is built from this host, so the host needs `busybox-static`,
  `git` and CA certificates (the setup installs them).
- Claude (`--agent claude`) is what the menu starts; `--provider openai` stores
  a key for codex but the menu still starts claude helpers.
- Watch-a-screen depends on the desktop wrapper (`flock-desktop`); without it
  entry 4 explains that instead of failing.

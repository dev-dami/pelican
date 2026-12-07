# flock

flock is the friendly layer on top of [pelican](../pelican): pelican gives every
AI helper its own sandbox, flock gives you one command to install it and one
plain-language menu to use it. Nobody who logs in ever types a pelican command.

## 30-second setup

On a host where pelican is already installed, as root:

```sh
git clone <this repo> flock && cd flock
sudo sh setup.sh --desktop --ssh --ssh-key ~/.ssh/id_ed25519.pub
ssh helper@<host-ip>
```

That is the whole thing: the third command lands in the menu, and `1` starts
your first helper. `setup.sh` prints the `ssh` line for you at the end.

No AI key at hand? Add `--skip-key`: helpers start and screens work, and asking
one anything waits until a key is stored (`sh setup.sh --key-file FILE`).
Nervous? `sudo sh setup.sh --dry-run` prints every step and changes nothing.

## Measured on a real host

Times below are `time sh setup.sh --desktop --ssh --ssh-key <key> --skip-key` on
Ubuntu 24.04 (kernel 6.8, 4 vCPU), with pelican 0.1.1 already installed, its
images (`minimal`, `agent`, `desktop`) built, and the `--desktop` packages
present. A first-ever run on a bare host adds `apt-get` and the image builds,
which is minutes, not seconds.

| Run | Wall time | What it did |
| --- | --- | --- |
| first | **0.95 s** | set `security.socket_group` + restarted pelican, installed the menu and screen tools, created `helper`, authorised the key, wrote and validated the sshd drop-in, reloaded sshd |
| second | **0.67 s** | every step reported "already in place"; only the package check and sshd validation ran |

Both runs ended with exit status 0 and left `/etc/ssh/sshd_config` and
`/root/.ssh/authorized_keys` byte-identical (checked with `sha256sum` before and
after).

What the log looks like on the run that changes things:

```
==> Letting a helper use pelican without being root
    this needs a restart of pelican; anything running right now stops, which is fine at setup time
    written to the config file; the restart below is what applies it
    ok: set and restarted
    ok: socket /run/pelican/pelican.sock is srw-rw----, so the pelican group may use it
    took 0s
==> Adding the login 'helper'
    ok: created 'helper' (home /home/helper)
    ok: its main group is pelican (that is what the service looks at)
    ok: listed in the pelican group
    ok: your key is authorised for helper (/home/helper/.ssh/authorized_keys)
==> Opening the SSH front door for 'helper'
    ok: sshd accepts it (sshd -t)
    ok: the match applies: the login lands in the menu
    ok: reloaded sshd
Done in 1s.
```

## The real transcript

`ssh -i testkey helper@<host>` (scripted input: `4`, Enter, `2`, Enter, `5`,
`1`, Enter, `9`), with the menus and the repeating headers trimmed:

```
    Your helpers
  What would you like? (1-9) 4
  You do not have any helpers yet. Pick 1 to start one.
  Press Enter to go back to the menu.
    Your helpers
  What would you like? (1-9) 2
  Getting helper-1 ready with a screen of its own...
  helper-1 is ready and has its own screen.
  Pick 3 to ask it something, or 5 to look at its screen.
  Press Enter to go back to the menu.
    Your helpers (1)
  What would you like? (1-9) 5
  helper-1's screen:

    1) See a picture of the screen now
    2) Open a live view
    3) Go back

  Which one? (1-3) 1
  Taking a picture of helper-1's screen...

  The picture is saved in

    /home/helper/screen-helper-1-<date>.png

  Open that file to see it (I cannot draw pictures in this window).
  Press Enter to go back to the menu.
    Your helpers (1)
  What would you like? (1-9) 9
  Bye. Your helpers keep going; log back in any time.
```

The PNG is a real 1280x800 screenshot of the sandbox's sway session. Where a
text-window picture viewer exists (`chafa`, `viu`, `timg`, `img2txt`, `catimg`)
the menu draws it inline first and still prints the path. This host has none of
them, so the transcript shows the path only.

Nothing else gets through the same key:

```
$ ssh -i testkey helper@<host> sh            # the menu comes up; no shell, the command is ignored
$ ssh -i testkey helper@<host> 'pelican destroy desk1'
                                             # same: the menu, and desk1 is untouched
$ scp -i testkey file helper@<host>:/tmp/x
scp: Received message too long 169877565     # the menu answers instead of the scp protocol
$ ssh -N -L 15902:127.0.0.1:5900 helper@<host>   # then connect to 127.0.0.1:15902
channel 2: open failed: administratively prohibited: open failed
```

## What each step does

The script runs ten steps in order, prints `==> <step>` with a timer for each,
and checks the state before it changes anything, so running it twice is boring:

| Step | What it does |
| --- | --- |
| This machine | Linux, kernel 6.5+, cgroup v2 mounted, root. Refuses early with the reason. |
| Small tools | `apt-get install -y --no-install-recommends busybox-static git ca-certificates`. `--desktop` adds `sway grim wtype wayvnc foot xkb-data fonts-dejavu-core`. |
| pelican program | Uses `/usr/local/bin/pelican` if it is there; else the copy in `$PELICAN_SRC/zig-out/bin`; else builds it (`zig build -Doptimize=ReleaseSafe`); else prints the release download recipe from pelican's `docs/INSTALL.md`. |
| Service | `sh $PELICAN_SRC/packaging/install.sh --start --binary …` — installs the binary, `/etc/pelican/pelican.toml`, the systemd unit, and starts it. Skipped when already installed. |
| Socket access | `pelican config set security.socket_group=pelican`, then `systemctl restart pelican`. The socket is opened once at start, so a reload is not enough: it is a restart, and anything mid-turn stops. `config set` exits 3 for a setting that needs that restart; the script checks the file and the socket instead of trusting the status. |
| Toolbox | `pelican image create agent` (about 36 MiB, copied from the host). Skipped when the image exists. |
| Your AI key | Reads it from `--key-file FILE` or `$FLOCK_KEY`, else asks once (not echoed), else with `--skip-key` leaves it for later. Written to `/etc/pelican/secrets/<provider>.key`, mode 0600, root only: it never enters a sandbox. Then `pelican config set agents.creds.claude_api_key_file=…`. Skipped when a key file is already there. |
| The menu | Installs `flock-menu` as `/usr/local/bin/flock-menu`, and — when `$PELICAN_SRC/contrib/desktop` is there (a pelican source tree next to this repo is found by itself) — the screen tools: the real script and the settings it reads go to `/usr/local/share/flock/`, and `/usr/local/bin/flock-desktop` is a two-line front door that runs the copy there. |
| The login | `useradd --create-home --gid pelican --shell /usr/local/bin/flock-menu helper`, `--ssh-key FILE` goes into `/home/helper/.ssh/authorized_keys`. `--user NAME` picks another login. |
| The front door | Only with `--ssh`: writes `/etc/ssh/sshd_config.d/60-flock-helper.conf` (`Match User helper`, `ForceCommand /usr/local/bin/flock-menu`, no TCP/agent/stream/X11 forwarding, `PermitTunnel no`, `PermitOpen none`), then validates it with `sshd -t` and `sshd -T -C user=…`. If either objects, the file is removed (or the previous one restored) and the step fails loudly. |

Options: `--dry-run`, `--desktop`, `--ssh`, `--user NAME`, `--ssh-key FILE`,
`--key-file FILE`, `--skip-key`, `--provider claude|openai|deepseek`,
`--host-ip IP`. Environment: `FLOCK_KEY`, `PELICAN_SRC`, `FLOCK_HOST_IP`,
`PELICAN`.

### Why the login's *main* group is `pelican`

The daemon decides who may use its socket from the credentials the kernel
reports for the connecting process, and those carry the **primary** group only.
A login that has `pelican` as merely one of several groups is refused
(`permission denied on the daemon socket`), because the daemon cannot see that
membership at all. So `setup.sh` makes `pelican` the login's main group (and
lists it as a member too, so `/etc/group` and `id` agree with what works).

## The menu

`flock-menu` is what the `helper` login sees: nine numbered choices, no pelican
vocabulary anywhere, no way to reach a shell.

```
1) Start a new helper                 pelican spawn helper-N --agent claude
2) Start a helper with its own screen flock-desktop up helper-N
3) Ask a helper something             pelican turn NAME "…" --wake
4) See what my helpers are doing      pelican list --json
5) Watch a helper's screen            flock-desktop shot / watch
6) Let a helper rest                  pelican hibernate NAME
7) Wake a helper                      pelican resume NAME
8) Say goodbye to a helper            pelican destroy NAME (asks first; "kept it" on anything but y)
9) Leave
```

A login sees only its own helpers: pelican lists one user's instances, so the
`helper` login never sees an admin's desktop.

Ctrl-C and Ctrl-Z are trapped: they print a line and return to the prompt. A
helper that cannot be reached, a failed turn, or missing screen tools all end in
one friendly sentence plus pelican's own message, never a stack trace.

## Watching a screen

Entry 5 asks which of two things to do:

- **See a picture of the screen now** — `flock-desktop shot` into
  `~/screen-<helper>-<date>.png`, drawn in the window when a text picture viewer
  is installed, and always named by path. This is the one that works over `ssh`.
- **Open a live view** — `flock-desktop watch` starts a VNC server inside the
  sandbox and prints `Open a viewer at 127.0.0.1:<port>`, plus the one-line
  `ssh -L <port>:127.0.0.1:<port> helper@<host>` tip for laptops.

Two limits are worth knowing, both by design:

- the forward is loopback-only and **private to the uid that opened it**, so the
  viewer has to run as the same person. The menu says so in the same plain words.
- the helper login may not forward ports (`AllowTcpForwarding no`), so the
  `ssh -L` tip printed to a helper does not work from a laptop today; the menu
  says that too and points at the picture instead. Whoever runs the host can
  open the view from their own login instead.

Entry 2 and entry 5 need the `desktop` image plus `[networks.desktop]` and
`[profiles.desktop]` in `/etc/pelican/pelican.toml` (see pelican's
`contrib/desktop/README.md`). `setup.sh` does not create those; without them
entry 2 fails with pelican's own message and nothing else breaks.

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
secret = "deepseek"
calls = "openai-chat"
grant = ["*"]
```

`config set` cannot create `[providers.*]` tables, which is why that step edits
the file (atomically: rewritten, reloaded, and `die` if pelican refuses it).
Pointing an agent at that provider needs its own `[agents.<name>]` adapter with
`key_env`/`base_url_env`; that part is not wired up here and is untested.

## Uninstall

```sh
sudo rm -f /etc/ssh/sshd_config.d/60-flock-helper.conf && sudo systemctl reload ssh
sudo rm -f /usr/local/bin/flock-menu /usr/local/bin/flock-desktop
sudo rm -rf /usr/local/share/flock
sudo userdel -r helper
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

Drives the menu against a stub `pelican` and a stub `flock-desktop` that log
their argv, asserts the exact command for every entry (including the two screen
choices), checks that no jargon reaches the screen and that no shell is ever
started, parses every script with `sh -n` (and `shellcheck -s sh` when it is
installed), and — as root — runs `setup.sh --dry-run` and asserts that the
config file, the logins and `sshd_config.d` are exactly as they were.

## Limits

- Debian/Ubuntu package names only; the package step says so and stops.
- The agent image is built from this host, so the host needs `busybox-static`,
  `git` and CA certificates (the setup installs them).
- Claude (`--agent claude`) is what the menu starts; `--provider openai` stores
  a key for codex but the menu still starts claude helpers.
- Watching a screen needs the desktop image and the two config tables above;
  without the screen tools installed at all, entries 2 and 5 say so instead of
  failing.
- A live view is private to the user who opened it, and the helper login may not
  forward ports, so a laptop sees a picture rather than a live view.
- `pelican` refuses the socket to any login whose *main* group is not `pelican`;
  a login created by hand with `usermod -aG pelican` alone will not work.

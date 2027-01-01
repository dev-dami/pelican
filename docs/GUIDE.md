# Pecks guide

The short version is in the [README](../README.md). This page has the detail.
A *peck* is a sandbox for one repo.

## Set up the server

Run all of this as root.

1. **Check the machine.** Linux 6.5 or later with cgroup v2. No KVM.
2. **Install Claude Code** with its own installer:
   `curl -fsSL https://claude.ai/install.sh | bash`.
3. **Install the tools Claude should have** (compilers, `node`, `python3`) with
   your package manager. A peck sees the server's `/usr`, read-only.
4. **Build and install**, in your clone of the repository:

   ```sh
   zig build -Doptimize=ReleaseSmall
   sh packaging/install.sh
   ```

   This adds `/usr/local/bin/pelican`, `/etc/pelican`, `/var/lib/pelican`, the
   `pelican` service, a `pelican` group and a `pelican-sandbox` user.
5. **Give it your API key:** `pelican setup`. It checks the machine first, then
   asks for the key without showing it. The key goes to
   `/etc/pelican/claude.key`, which only root can read. To read it from a file
   instead: `pelican setup --key-file PATH`. It also looks for `claude`; one the
   service would miss, such as `/root/.local/bin/claude`, is written to
   `agents.claude` in the config.
6. **Start it:** `systemctl enable --now pelican`.
7. **Check it:** `pelican doctor`. The `claude` and `claude key` lines should
   have a tick. Lines about `codex` or a missing image do not matter for pecks.

Then set up the laptop as the README says. Use an ssh key: the laptop script
opens more than one connection.

## Preview links on your own domain

This is optional: without it, `pelican preview` gives a localhost link over ssh.
With it, the link is an https address that also works on a phone.

Use a separate domain that hosts nothing else (for example one bought just for
this), not a subdomain of your site. A preview runs the peck's code in your
browser, and under your site's domain it could get past your sites' cookie and
SameSite protection. Nothing checks this for you.

Run `PELICAN_PREVIEW_DOMAIN=<that domain> pelican setup`: it prints what to add
to the service, the DNS record, and a Caddy or nginx block. Both send requests
to the daemon's Unix socket, `/run/pelican/preview.sock`, which the daemon makes
when it starts, so the web server must run on the same machine.

## A new API key

Run `pelican setup` again on the server and paste the new key. It is used from
the next request. No restart is needed.

## Upgrading

On the server, in your clone:

```sh
git pull
zig build -Doptimize=ReleaseSmall
sh packaging/install.sh          # restarts the service if the binary changed
```

Your key, config and pecks stay. The restart interrupts a Claude that is working;
the next `pelican run` continues the conversation.

On the laptop, fetch the script again:

```sh
ssh root@your-vps pelican client > ~/.local/bin/pelican
```

What a new version can refuse:

| Message | What to do |
|---|---|
| `protocol version mismatch with the daemon` | `systemctl restart pelican` |
| `expected format 4` (the service will not start) | The data in `/var/lib/pelican` is from another version. It is not converted. Get your work out with the old version (`pelican apply`), then move the folder away and start again. |
| `config reload refused`, or the service will not start, naming a setting | That setting was removed. The message says which line and what to do. Edit `/etc/pelican/pelican.toml`. |

## Removing everything

Bring back any work you want first (`pelican apply`). On the server:

```sh
systemctl disable --now pelican
sh /usr/local/share/pelican/install.sh --uninstall --purge-data
rm -rf /etc/pelican                  # your API key is in here
```

`--purge-data` deletes every peck and everything in it.

On each laptop:

```sh
rm ~/.local/bin/pelican
rm -rf ~/.config/pelican ~/.local/state/pelican
```

Branches made by `pelican apply` stay in your repos.

## When something goes wrong

**`pelican: not logged in; run: pelican login <destination>`**
Run `pelican login root@your-vps` on the laptop.

**`pelican: cannot reach root@your-vps`**
The line above it is from `ssh`. Make `ssh root@your-vps true` work first.

**`pelican: pelican is not installed on root@your-vps, or is not on its PATH`**
Do the server set-up, or check `ssh root@your-vps command -v pelican`.

**`pelican: the daemon is not running (no socket at ...)`**
On the server: `systemctl start pelican`. If it stops again:
`journalctl -u pelican -n 50`.

**`permission denied on the daemon socket`**
You logged in as a user that is not root. Log in as root, or do what the rest of
the message says.

**`Claude Code was not found on the server`**
On the server: install it (step 2), run `pelican setup` again, then
`pelican config reload`. Then `pelican run`; the repo is already in the peck.

**`nothing was sent from this repo to this server; run `pelican run` first`**
`diff` and `apply` need a peck made by `run`, from the same folder.

**`this peck still has the older copy of your files`**
Your files changed after they were sent. To send them again: `pelican apply`,
merge what you want, `pelican rm`, `pelican run`. `rm` also drops the peck's
conversation.

**`branch pelican/<peck> already exists`**
The branch has commits that the peck's new work does not, such as your own. Rename
it and apply again: `git branch -m pelican/<peck> first-try`.

**`branch pelican/<peck> is checked out`**
Switch to another branch in that worktree, then `pelican apply` again.

**`the preview listener could not be opened on ...`**
The message ends with the reason. Fix it, then run `pelican preview` again. The
daemon's log has the same line from when it started.

**`this repo has no peck yet`** or **`peck not found`**
`pelican run` makes one; then `allow` works.

**`give one site name, such as pypi.org`**
`pelican allow` takes a bare name: no `https://`, no path, no `*`, no IP address.

**`Claude is already running in this peck; reconnecting without sending the prompt.`**
Type the request on Claude's screen.

**`shallow clones are not supported`**, **`submodules`**, **`Git LFS`** or
**`nested git repositories`**
A peck cannot hold these yet. For a shallow clone: `git fetch --unshallow`.

**`pelican setup: no terminal to read the key from; pass --key-file PATH`**
Run `setup` in a real terminal (with ssh, use `ssh -t`), or use `--key-file`.

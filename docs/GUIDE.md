# Pecks guide

The short version is in the [README](../README.md). This page has the detail.
A *peck* is a sandbox for one repo.

## Set up the server

Run all of this as root.

1. **Check the machine.** Linux 6.5 or later with cgroup v2. No KVM.
2. **Install Claude Code** with its own installer, then link it:
   `ln -s /root/.local/bin/claude /usr/local/bin/claude`. The service looks in
   system folders such as `/usr/local/bin`, not in `/root/.local/bin`.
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
   instead: `pelican setup --key-file PATH`.
6. **Start it:** `systemctl enable --now pelican`.
7. **Check it:** `pelican doctor`. The `claude` and `claude key` lines should
   have a tick. Lines about `codex` or a missing image do not matter for pecks.

Then set up the laptop as the README says. Use an ssh key: the laptop script
opens more than one connection.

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
rm /usr/local/bin/claude             # only the link you made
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

**`claude binary not found (BinaryNotFound) on the daemon's PATH ...`**
On the server: `ln -s /root/.local/bin/claude /usr/local/bin/claude`, then
`pelican run` again. The repo is already in the peck.

**`nothing was sent from this repo to this server; run `pelican run` first`**
`diff` and `apply` need a peck made by `run`, from the same folder.

**`branch pelican/<peck> already exists`**
You applied this peck before. Rename the old branch and apply again:
`git branch -m pelican/<peck> first-try`.

**`no instance 'peck-...' (not_found)`** or **`peck not found`**
This repo has no peck. `pelican run` makes one; then `allow` works.

**`expected one DNS domain (bad_params)`**
Give `pelican allow` a bare name such as `pypi.org`: no `https://`, no path, no
`*`, no IP address.

**`Claude is already running in this peck; reconnecting without sending the prompt.`**
Type the request on Claude's screen.

**`shallow clones are not supported`**, **`submodules`**, **`Git LFS`** or
**`nested git repositories`**
A peck cannot hold these yet. For a shallow clone: `git fetch --unshallow`.

**`pelican setup: no terminal to read the key from; pass --key-file PATH`**
Run `setup` in a real terminal (with ssh, use `ssh -t`), or use `--key-file`.

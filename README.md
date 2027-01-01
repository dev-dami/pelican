<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/pelican-logo-white.svg">
    <img alt="pelican" src="assets/brand/pelican-logo.svg" width="440">
  </picture>
</p>

Pelican runs Claude Code on your repo, on your own VPS, from your laptop, inside a
peck: a sandbox for one repo.

## What it looks like

```
$ pelican run "add a line to notes.txt"
  (the Claude Code screen opens; you press Ctrl-] to leave it)
Detached from Claude.

$ pelican list
NAME                     STATE      AGENT   MEM                    LAST ACTIVE
hello-c698097d10         idle       claude  37.9MiB/1GiB           7s ago

$ pelican diff
diff --git a/notes.txt b/notes.txt
index ce01362..94954ab 100644
--- a/notes.txt
+++ b/notes.txt
@@ -1 +1,2 @@
 hello
+world

$ pelican apply
git switch pelican/hello-c698097d10
```

## Set up the server

You need a Claude API key, and Zig 0.16 to build. Run all of this as root.

```sh
apt install git curl
curl -fsSL https://claude.ai/install.sh | bash
ln -s /root/.local/bin/claude /usr/local/bin/claude

cd pelican                               # your clone of this repository
zig build -Doptimize=ReleaseSmall
sh packaging/install.sh
pelican setup                            # asks for the API key, hidden
systemctl enable --now pelican
```

The `ln` line matters: the service does not look in `/root/.local/bin`.
There is no release download yet, so you build from source.

## Set up the laptop

The laptop needs `git`, `ssh` and an ssh login to the server as root.

```sh
mkdir -p ~/.local/bin
ssh root@your-vps pelican client > ~/.local/bin/pelican
chmod +x ~/.local/bin/pelican
export PATH="$HOME/.local/bin:$PATH"     # also add this to your shell profile
pelican login root@your-vps
```

You can skip all this and run the same commands on the server itself.

## Daily commands

Run these inside a git repository.

| Command | What it does |
|---|---|
| `pelican run` | open Claude in this repo's peck; the first time, make it |
| `pelican run "fix the tests"` | the same, with a first prompt |
| `pelican diff` | show what changed in the peck |
| `pelican apply` | bring the work back as branch `pelican/<peck>` |
| `pelican allow pypi.org` | let this peck reach one site |
| `pelican list` | show your pecks |
| `pelican rm` | delete this repo's peck, with any work you did not apply |

- **Ctrl-]** leaves the screen. Claude keeps working. `pelican run` brings you back.
  If your connection drops, Claude keeps working too.
- **The repo is copied once**, on the first `run`, with your uncommitted and new
  files. Ignored files are never sent. Later changes on your laptop are not sent.
  For a fresh copy: `pelican apply`, merge what you want, `pelican rm`, `pelican run`.
- A prompt is sent only when Claude starts, not to one already running.
- `apply` never touches your files or your current branch.
- A peck has the programs in the server's `/usr`. Install your compilers there.

More in [the guide](docs/GUIDE.md): a new key, upgrades, removal and errors.

## What is protected, and what is not

- **Pecks share the server's kernel.** Use them for your own repos, on a server
  you can rebuild. Do not use them to run strangers' malicious code.
- **Your real API key never enters a peck.** The peck holds a stand-in, and the
  server adds the real key on the way to the model. Code in the peck can still
  use the model that way, and you pay for it.
- **The network is off**, except the model and the sites you allow. Anything in
  the peck can be sent to a site you allow.
- Claude does not stop to ask permission inside the peck.
- A peck sees the server's `/usr`, read-only. It does not see `/root`, other
  people's home folders or the server's key file.
- Read the diff before you run what Claude wrote on your laptop.

## What it needs

- A VPS with Linux 6.5 or later, cgroup v2, and root. No KVM.
- Tried on Ubuntu 24.04, kernel 6.8, x86_64. The laptop script is plain `sh`.
- Repos with submodules, Git LFS, nested repos or a shallow clone are refused.

## What it costs

Measured on a busy VPS with 4 AMD EPYC vCPUs and 8 GB, Ubuntu 24.04, with a
stand-in for the model, on a repo of 20,000 small files (1 MB to upload):

| | Time |
|---|---|
| First `pelican run` until Claude is ready | SPEED_FIRST |
| A later new peck (median of 10) | SPEED_MEDIAN |
| Coming back to a running Claude (median) | SPEED_RECONNECT |

Real runs add your network and the model's own time. A Claude you left, once
quiet, is frozen and uses about 40 MB and no CPU. After 5 more minutes it is
ended and its memory is free. The next `run` continues the conversation.

## License

No license has been chosen yet, so all rights are reserved.

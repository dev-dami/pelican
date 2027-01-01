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
pelican: press Ctrl-] to leave Claude's screen. It keeps working; `pelican run` brings you back.
  (the Claude Code screen opens; you press Ctrl-])
Detached from Claude. It keeps working; `pelican run` brings you back.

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

cd pelican                               # your clone of this repository
zig build -Doptimize=ReleaseSmall
sh packaging/install.sh
pelican setup                            # finds claude; asks for the API key, hidden
systemctl enable --now pelican
```

There is no release download yet, so you build from source.

## Set up the laptop

The laptop needs `git`, `ssh` and an ssh login to the server as root. (Without a
laptop, run the same commands on the server itself.)

```sh
mkdir -p ~/.local/bin
ssh root@your-vps pelican client > ~/.local/bin/pelican
chmod +x ~/.local/bin/pelican
export PATH="$HOME/.local/bin:$PATH"     # also add this to your shell profile
pelican login root@your-vps
```

## Daily commands

| Command, inside a git repository | What it does |
|---|---|
| `pelican run` | open Claude in this repo's peck; the first time, make it |
| `pelican run "fix the tests"` | the same, with a first prompt |
| `pelican diff` | show what changed in the peck |
| `pelican apply` | bring the work back as branch `pelican/<peck>`; touches nothing else |
| `pelican preview` | open the dev server running in this peck; add a port if there are several |
| `pelican allow pypi.org` | let this peck reach one site; with no site, list them |
| `pelican list` | show your pecks |
| `pelican rm` | delete this repo's peck, with any work you did not apply |

- **Ctrl-]** leaves the screen. Claude keeps working, also if your connection
  drops. `pelican run` brings you back.
- **The repo is copied once**, on the first `run`, with your uncommitted and new
  files. Ignored files are never sent. Later changes on your laptop are not sent,
  and `run` says so. For a fresh copy: `pelican apply`, merge what you want,
  `pelican rm`, `pelican run`.
- A prompt is sent only when Claude starts, not to one already running.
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
- **A preview link logs in the first browser that opens it**, within two minutes.
  Don't share it. The page is Claude's code running in your browser.
- **For preview links on a domain, use one that hosts nothing else** (for example
  one bought just for this), not a subdomain of your site. Peck pages there could
  get past your site's cookie protection. `pelican setup` cannot check this.
- **In a preview your app's cookies are renamed**, so page script cannot find
  them by name, and cookies the script sets do not reach the dev server.
- **A GET page in a dev server should not change anything**: another peck's page
  can send your browser there.
- A peck sees the server's `/usr`, read-only, but not `/root`, `/home` or the
  server's key file.
- Read the diff before you run what Claude wrote on your laptop.

## What it needs

- A VPS with Linux 6.5 or later, cgroup v2, and root. No KVM.
- Tried on Ubuntu 24.04, kernel 6.8, x86_64, with a Linux laptop.
- Repos with submodules, Git LFS, nested repos or a shallow clone are refused.

## What it costs

Measured on a busy VPS with 4 AMD EPYC vCPUs and 8 GB, Ubuntu 24.04, with a
stand-in for the model, on a repo of 20,000 small files (1 MB to upload):

| | Time |
|---|---|
| First `pelican run` until Claude is ready | 3.3 s |
| A later new peck (median of 10) | 2.4 s |
| Coming back to a running Claude (median) | 0.2 s |

Your network and the model add to this. A Claude you left is frozen once it is
quiet: no CPU, about 40 MB. After 5 minutes it is ended and the memory is free.
The next `run` continues the conversation.

No license has been chosen yet, so all rights are reserved.

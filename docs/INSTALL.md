# Installing Pelican Core

Pelican Core is one static binary (about 150 KiB) plus a config file and a
systemd unit. A release tarball unpacks to under 200 KiB. It has no runtime
dependencies: no Docker, no libc, no package manager.

Needs Linux with cgroup v2, on x86_64 or aarch64. The minimum kernel version
is not settled yet. Tested on Ubuntu 24.04 (kernel 6.8).

## Quick install

Releases are not published yet (see [Open questions](#open-questions)).
Once they are, set `URL` to the release download directory and `VER` to the
release version. `scripts/release.sh` names tarballs
`pelican-<VER>-<arch>-linux.tar.gz`, where `<VER>` is `.version` in
`build.zig.zon` (currently `0.1.0-dev`).

The steps download into a fresh temp dir, check the tarball against
`sha256sums` before unpacking anything, and only then run the installer. Do
not pipe a download into a shell.

```sh
set -eu
URL=https://example.invalid/pelican/releases/0.1.0-dev   # the real download dir
VER=0.1.0-dev
NAME="pelican-$VER-$(uname -m)-linux"
DIR="$(mktemp -d)"
curl -fsSL -o "$DIR/$NAME.tar.gz" "$URL/$NAME.tar.gz"
curl -fsSL -o "$DIR/sha256sums"   "$URL/sha256sums"
# Keep only our tarball's line; a missing line fails here.
grep -F "  $NAME.tar.gz" "$DIR/sha256sums" >"$DIR/$NAME.sha256"
(cd "$DIR" && sha256sum -c "$NAME.sha256")
tar -xzf "$DIR/$NAME.tar.gz" -C "$DIR"

# As root: system service, started now
sudo sh "$DIR/$NAME/install.sh" --start
# Or as a normal user: rootless, no sudo
sh "$DIR/$NAME/install.sh" --start

rm -rf "$DIR"
```

`sha256sums` only proves the tarball matches the list from the same server.
It does not prove who published it. Get the checksums over a channel you
trust if you can (signed releases are an open question).

From a source tree, build first and run the installer from `packaging/`:

```sh
zig build -Doptimize=ReleaseSmall
sudo sh packaging/install.sh            # or without sudo for rootless
```

The installer is idempotent. Run it again to upgrade. It never overwrites a
`pelican.toml` that already exists.

## Root or rootless

`install.sh` checks who runs it.

| | Root | Rootless (any user) |
| --- | --- | --- |
| Binary | `/usr/local/bin/pelican` | `~/.local/bin/pelican` |
| Config | `/etc/pelican/pelican.toml` | `$XDG_CONFIG_HOME/pelican/pelican.toml` (`~/.config/pelican`) |
| Data | `/var/lib/pelican` | `$XDG_DATA_HOME/pelican` (`~/.local/share/pelican`) |
| Socket | `/run/pelican/pelican.sock` | `$XDG_RUNTIME_DIR/pelican/pelican.sock` |
| Service | `pelican.service` (system) | `pelican.service` (systemd `--user`) |
| Group | `pelican`: members may use the socket | none |
| Isolation | `full` | `full`, `light` or `limits_only`; see below |

**Root.** The unit sets `Delegate=yes`, so the daemon owns the cgroup subtree
below its unit and can give each instance its own limits. It also sets
`Restart=on-failure` and a hardening subset that still allows namespaces,
overlay mounts and cgroup writes. The unit file lists the options it leaves
out and why. The installer starts nothing unless you pass `--start`.

**Rootless.** If you have a systemd user session, the installer adds a
`systemd --user` unit with `Delegate=yes`. On a headless VPS the user manager
stops when you log out. To keep it running, an admin runs this once:

```sh
sudo loginctl enable-linger <user>
```

With no user session (for example inside `su` or a container), there is no
unit. Run the daemon yourself:

```sh
~/.local/bin/pelican daemon --foreground
```

Add `~/.local/bin` to your `PATH` if it is not there already.

**`XDG_CONFIG_HOME` caveat.** The installer writes the user unit to
`$XDG_CONFIG_HOME/systemd/user/` and the config to
`$XDG_CONFIG_HOME/pelican/`. The systemd user manager only looks there, and
the daemon only finds that config, if the manager's own environment has the
same `XDG_CONFIG_HOME` (set it in `~/.config/environment.d/`). Your login
shell's value does not reach it. If you set a custom `XDG_CONFIG_HOME` only in
your shell, unset it while installing, or check `systemctl --user cat pelican`
after installing.

Install paths may contain spaces, `&` or `%`; the installer quotes `ExecStart`
for systemd. systemd allows no quotes or backslashes in an executable path, so
the installer refuses those when it writes a unit (`--no-systemd` still works).

### Installer options

```text
--start            enable and start the service after installing
--no-systemd       do not install a systemd unit
--prefix DIR       stage the files under DIR (for packaging and tests); a staged
                   install never runs systemctl, groupadd or apparmor_parser
--binary PATH      install this binary instead of the bundled one
--apparmor-userns  root only, opt-in; see "Rootless on Ubuntu" below
--uninstall        remove what was installed; keeps data and an edited config
--purge            with --uninstall: also remove data, config and the group
```

## Uninstall

```sh
sudo sh install.sh --uninstall           # keeps /var/lib/pelican and an edited config
sudo sh install.sh --uninstall --purge   # removes everything, including the data
```

The installer writes what it created to `<data dir>/.install-state` and removes
only those files and directories. It refuses a record that is a symlink, is
not owned by the uninstalling user, is group- or other-writable, or names a
path outside the expected locations. Directories that existed before the
install are never removed. `--purge` removes the data dir only if the install
created it, it resolves to exactly the expected path, and it is on the same
filesystem as its parent. With no record, `--uninstall` lists the files it
would remove and needs `--force`.

## Isolation rungs

Pelican picks the strongest isolation the host allows when the daemon starts.
`pelican doctor` and `pelican status` report the result.

| Rung | When | What an instance gets |
| --- | --- | --- |
| `full` | root, or rootless where unprivileged user namespaces keep their capabilities | user, pid, mount, net, ipc and uts namespaces; a private overlay rootfs with `pivot_root`; Landlock; seccomp; cgroup limits |
| `light` | rootless where user namespaces are restricted (Ubuntu 24.04 by default) | user (unmapped), pid, net, ipc and uts namespaces; no private filesystem view, so Landlock pins the workspace; seccomp; `no_new_privs`; rlimits; cgroup limits if delegated |
| `limits_only` | no usable namespaces | resource limits only. **This is not a security boundary.** Instances can see and touch everything the daemon's user can. |

### Rootless on Ubuntu

Ubuntu 23.10 and later set `kernel.apparmor_restrict_unprivileged_userns=1`.
Rootless instances then get `light`. A root install can opt in to `full` for
rootless users:

```sh
sudo sh install.sh --apparmor-userns
```

This adds `/etc/apparmor.d/pelican`, which lets the pelican binary create
user namespaces. Know the cost before you use it:

- Ubuntu restricts user namespaces because they give unprivileged code access
  to kernel features that used to need root. Many recent local root exploits
  go through them.
- With the profile, **any local user who can run the pelican binary**, and
  every process an instance starts, gets that access back.
- A root daemon does not need it. Use it only if you need rootless `full` and
  you trust the local users. To limit who can use it:
  `sudo chgrp pelican /usr/local/bin/pelican && sudo chmod 0750 /usr/local/bin/pelican`.

- The profile attaches to the resolved path of `/usr/local/bin/pelican` only.
  A rootless install's own copy in `~/.local/bin` gets no exception, so
  rootless users who want `full` must run the root-installed binary.
- Re-running the installer keeps a restricted mode (`0750`, `0710`, `0700`)
  and group on the binary, so an upgrade does not widen who may use it.

`--uninstall` removes the profile and unloads it if it is loaded. A failed
unload is reported and makes `--uninstall` exit non-zero. The installer never
changes sysctls.

## Security: the honest version

- **Instances share the host kernel.** Namespaces, cgroups, Landlock and
  seccomp reduce what an instance can do, but one kernel bug can let it
  escape. Pelican Core is not a VM and gives no hardware isolation.
- **Untrusted code belongs in a VM.** If you run code from strangers, run
  Pelican Core inside a VM and treat the whole VM as the boundary.
- The root daemon runs as root. Anyone in the `pelican` group can drive it
  through the socket, so treat membership like sudo for instance workloads.
- `limits_only` is a resource limit, not isolation.
- Keep the kernel patched. Everything above depends on it.

## Building releases

```sh
scripts/release.sh                 # dist/pelican-<ver>-{x86_64,aarch64}-linux.tar.gz + sha256sums
scripts/release.sh --arch x86_64   # one arch only
```

The script cross-compiles static musl `ReleaseSmall` binaries with Zig, packs
the binary, the default config, both units, `install.sh`, `LICENSE`, `README`
and `BUILD-INFO`, and fails if an unpacked tree is over 300 MB.

## Open questions

- Release hosting and the final download URL.
- License: `LICENSE` is a placeholder.

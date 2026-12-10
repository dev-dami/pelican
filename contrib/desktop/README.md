![A sandboxed sway desktop: two foot terminals, titlebars and a bar reading "pelican sandbox"](demo.gif)

What you are seeing (`demo.sh` echoes each command as it runs it):

1. The empty desktop with the "pelican sandbox" bar: `flock-desktop reset desk1`.
2. The first terminal opens and `echo "hello from a sandboxed agent"` appears: `flock-desktop run desk1 foot -T 'agent shell'`, then `type desk1 '...'` and `key desk1 Return`.
3. A second terminal tiles in beside it: `flock-desktop run desk1 foot -T 'agent shell 2'`.
4. The blue focus border and cursor jump between terminals, and the next keystrokes land in the clicked one: `flock-desktop click desk1 300 400`, then `click desk1 950 400`.
5. `uname -a` and `ls -a /workspace` run in the right terminal: `flock-desktop type desk1 'uname -a'`, `key desk1 Return`. `shot desk1 demo.png` took the still.

# Desktop: a GUI desktop in a Pelican sandbox

`flock-desktop` runs a headless desktop (sway on the wlroots `headless`
backend) inside one Pelican instance and drives it from the host: screenshots,
cursor, clicks, keystrokes, launched apps and a VNC mirror. No X11, no GPU, no
`/dev/dri`, no `/dev/input` — the compositor renders with pixman and is fed by
`swaymsg`, `wtype` and `grim`, all running inside the sandbox.

```
host ── flock-desktop ── pelican exec ─▶ instance: sway (headless) ◀ grim / wtype / swaymsg
                                    └─▶ instance: apps (foot, ...)
host VNC client ── pelican port --private ─▶ instance: wayvnc :5900
```

## Host prerequisites

Ubuntu 24.04: `sway grim wtype wayvnc foot`, `xkb-data`, `fonts-dejavu-core`,
plus the Pelican daemon (`pelican doctor` must report rung `full`).

## The image

The compositor and its libraries are **copied** into the layer, not bound: a
`unix_sockets` launch refuses host binds.

```sh
pelican image create minimal
pelican image create agent
pelican image extend agent --name desktop \
  --with host:sway --with host:grim --with host:wtype --with host:wayvnc \
  --with host:foot --with host:swaymsg \
  --with dir:/usr/share/X11/xkb --with dir:/usr/share/fonts --with dir:/etc/fonts
```

## The config

A Wayland compositor lives on an AF_UNIX socket, so the network policy needs
`unix_sockets = true` (full rung only, and every image layer must be sealed,
which is why the image above must be built from `agent`/`minimal`, not `host`).
A desktop must also survive host memory pressure, or the governor evicts it
mid-session:

```toml
[networks.desktop]
mode = "isolated"
outbound = "none"
ports = []
unix_sockets = true

[profiles.desktop]
memory_min = "256MiB"
memory_max = "2GiB"
hibernate = false          # never evicted or parked by the governor
```

Then `pelican config reload`.

## Use

```sh
export PELICAN_DESKTOP_PROFILE=desktop     # the profile above
contrib/desktop/flock-desktop up desk1     # spawn if needed, start sway
contrib/desktop/flock-desktop run desk1 foot
contrib/desktop/flock-desktop click desk1 400 300          # 4th arg: right, else left
contrib/desktop/flock-desktop move desk1 400 300
contrib/desktop/flock-desktop type desk1 'echo hello'
contrib/desktop/flock-desktop key desk1 Return
contrib/desktop/flock-desktop shot desk1 demo.png   # NAME OUT.png
contrib/desktop/flock-desktop reset desk1   # destroy, then up
contrib/desktop/flock-desktop watch desk1   # prints host:port for a VNC client
contrib/desktop/flock-desktop down desk1    # destroy instance and workspace
```

Environment: `PELICAN` (binary), `PELICAN_DESKTOP_IMAGE` (`desktop`),
`PELICAN_DESKTOP_NETWORK` (`desktop`), `PELICAN_DESKTOP_PROFILE` (none),
`PELICAN_DESKTOP_RUNTIME` (`/tmp/xdg`), `PELICAN_DESKTOP_VNC_PORT` (`5900`),
`PELICAN_DESKTOP_CONF` (`sway.conf` next to the script),
`PELICAN_DESKTOP_FOOT_INI` (`foot.ini`), `PELICAN_DESKTOP_SWAYBAR`
(`/usr/bin/swaybar`), `PELICAN_DESKTOP_STATUS_SH` (`status.sh`).

Regenerate the gif with `contrib/desktop/demo.sh [NAME]` (ffmpeg or ImageMagick).

## How it works, and what bit

- `up` spawns `desk1` with `-- sleep infinity`, writes `sway.conf` into the
  workspace, starts `sway -c /workspace/sway.conf` as a durable process
  (`pelican proc start`) with `WLR_BACKENDS=headless WLR_RENDERER=pixman
  WLR_LIBINPUT_NO_DEVICES=1 XDG_RUNTIME_DIR=/tmp/xdg`, then waits until
  `swaymsg -t get_version` answers. About half a second on this host.
- `shot` runs `grim` inside, copies the PNG into the workspace and streams it
  out with `pelican read` (binary-safe).
- `click` is `swaymsg 'seat seat0 cursor set X Y'` then `cursor press button1`
  / `cursor release button1` (`button3` for right). `move` is the same `set`.
- `type` writes the text to `.flock-text` in the workspace and runs
  `wtype -M shift -m shift -s 150 -d 40`. The leading Shift press/release and
  the startup delay matter: a fresh virtual keyboard drops its first keystroke
  without them.
- `key` is `wtype -k`, `run` is `pelican exec --detach`, and `watch` starts
  `wayvnc 127.0.0.1 5900` inside, `pelican port NAME 5900 --auth token`, and a
  small python3-stdlib relay on a unix socket `DIR/NAME.vnc.sock` (DIR is
  `$XDG_RUNTIME_DIR/flock` or `/tmp/flock-UID`, mode 0700, socket 0600, never
  TCP) that sends the token as the first line of each connection. Only the
  owner uid can open it, so other local users get nothing. From a laptop:
  `ssh -L 5900:DIR/NAME.vnc.sock USER@HOST`, then a VNC client on
  `localhost:5900` (answers `RFB 003.008`). The token never reaches argv or the
  output. One relay per instance; `watch` replaces it.
  `flock-desktop bridge NAME` pipes stdin/stdout to that socket (starting the
  relay only if it is down). With it, a forced-command SSH login needs no
  forwarding at all: `ssh helper@host vnc NAME` is the pipe (flock-menu
  dispatches `vnc NAME` to `bridge`). sshd 9.6 only allows unix-socket
  forwarding together with `AllowTcpForwarding local` and no `PermitOpen`
  restriction, which also opens TCP, so `bridge` is the safe route.
- `sway.conf` holds the 1280x800 `HEADLESS-1` output, titlebars and focus
  colours, and a top bar whose `status_command` is `status.sh` (written into
  the instance as `.flock-status`, with the name filled in). `foot.ini` sets
  14pt DejaVu Sans Mono and is copied to `/workspace/.config/foot/`. No
  keybindings, Xwayland off. `focus_follows_mouse no` keeps the keyboard
  focus stable while the cursor is moved with absolute commands.

## Agent loop end to end

`flock-agent run` can drive this desktop with a scripted mock model (no API key). The
computer tools call bare `flock-desktop`, so the script has to be on `PATH`:

    export PATH="$PWD/contrib/desktop:$PATH"
    flock-agent run --model mock --sandbox desk1 --desktop desk1 \
        --script contrib/desktop/e2e-script.json "demo"

The script opens foot, types `echo flock-e2e-ok > /workspace/e2e.txt`, presses
Return, takes screenshots and reads the file back. `FLOCK_E2E=1 zig build
test-flock` runs the same script as a test against `desk1`; `e2e.png` is its
final frame.

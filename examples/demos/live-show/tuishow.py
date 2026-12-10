#!/usr/bin/env python3
"""TUI show: one sandboxed desktop `stage`.
LEFT  = interactive Claude Code TUI (foot) editing /workspace/stable-hearts.
RIGHT = Firefox showing the app served inside stage, driven by a host
        computer-use operator (claude -p sonnet, `op` tool only, x >= 640).
Judge = codex exec; its fixes are TYPED into the TUI.

usage: tuishow.py setup | live | rounds [--rounds N] [--target 9] | stop
The real OAuth token never enters the sandbox: gateway.py on the host swaps it in.
"""
import argparse, io, json, os, re, secrets, shutil, signal, subprocess, sys, tarfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import showrunner as SR  # noqa: E402
from PIL import Image  # noqa: E402
from showlib import FRAMES, LIVE, REC, ROOT, STAGE, emit, load_state, publish, save_state  # noqa: E402

FD = SR.FD
DESK_ENV = dict(os.environ, PELICAN_DESKTOP_IMAGE="desktop-cc", PELICAN_DESKTOP_PROFILE="desktop")
SR.DESK_ENV = DESK_ENV
WS = f"/var/lib/pelican/instances/{STAGE}/workspace"
RUN = os.path.join(ROOT, ".run")           # host-only runtime dir (gitignored)
TUIREC = os.path.join(REC, "tui-frames")   # all published JPEG frames, for the GIF
PIDS = os.path.join(RUN, "pids.json")
OP_MIN_X = 640


def sh(cmd, timeout=120, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def sx(script, timeout=120):
    return SR.stage_exec(script, timeout)


def detach(name, script):
    return sh(["pelican", "exec", STAGE, "--detach", "--name", f"{name}-{int(time.time()) % 100000}", "--",
               "sh", "-c", script])


def status(text, phase=None, **kw):
    SR.status(text, phase, **kw)


def pids():
    try:
        return json.load(open(PIDS))
    except (OSError, ValueError):
        return {}


def save_pid(k, v):
    p = pids()
    p[k] = v
    json.dump(p, open(PIDS, "w"))


# ---------------- setup ----------------
SETTINGS = {
    "permissions": {
        "defaultMode": "acceptEdits",
        "allow": ["Bash", "Edit(/workspace/**)", "Write(/workspace/**)", "Read(/workspace/**)"],
        "deny": ["Read(/workspace/gw/**)", "Edit(/workspace/gw/**)"],
    },
    "autoUpdates": False,
    "includeCoAuthoredBy": False,
    "spinnerTipsEnabled": False,
}

RUN_CLAUDE = """#!/bin/sh
export HOME=/workspace/home PATH=/workspace/bin:$PATH
export CLAUDE_CODE_OAUTH_TOKEN="$(cat /workspace/home/.gwtoken)"
export ANTHROPIC_BASE_URL=http://127.0.0.1:3129
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1
cd /workspace/stable-hearts
while :; do claude --model sonnet; echo "claude exited; restarting in 3s"; sleep 3; done
"""

RELAY = """const net=require('net');
net.createServer(c=>{const u=net.connect('/workspace/gw/gw.sock');
c.pipe(u);u.pipe(c);u.on('error',()=>c.destroy());c.on('error',()=>u.destroy());
}).listen(3129,'127.0.0.1',()=>console.log('relay 127.0.0.1:3129 -> gw.sock'));
"""

GRIM = ("mkdir -p /workspace/rec && export XDG_RUNTIME_DIR=/tmp/xdg WAYLAND_DISPLAY=wayland-1; "
        "i=100000; while :; do i=$((i+1)); grim -c -l 1 /workspace/rec/.f.png && mv /workspace/rec/.f.png /workspace/rec/f-$(date +%s)-$i.png; sleep 0.6; done")


def copy_app():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        t.add(SR.CODER_WS, arcname="stable-hearts",
              filter=lambda ti: None if re.search(r"(^|/)(node_modules|\.git|server\.log)($|/)", ti.name) else ti)
    SR.stage_write("app.tgz", buf.getvalue())
    r = sx("cd /workspace && rm -rf stable-hearts && tar -xzf app.tgz && rm app.tgz && cd stable-hearts && "
           "git init -q && git add -A && git -c user.email=s@s -c user.name=show commit -qm base")
    if r.returncode:
        raise RuntimeError("app copy failed: " + r.stderr[-300:])


def write_home(placeholder):
    proj = "/workspace/stable-hearts"
    cj = {"hasCompletedOnboarding": True, "theme": "dark", "numStartups": 5, "autoUpdates": False,
          "hasSeenTasksHint": True, "lastReleaseNotesSeen": "9.9.9", "bypassPermissionsModeAccepted": False,
          "projects": {proj: {"hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True,
                              "projectOnboardingSeenCount": 5, "allowedTools": []}}}
    files = {
        "home/.claude.json": json.dumps(cj),
        "home/.claude/settings.json": json.dumps(SETTINGS, indent=1),
        "home/.gwtoken": placeholder,
        "run-claude.sh": RUN_CLAUDE,
        "relay.js": RELAY,
        "status/.keep": "",
    }
    for p, data in files.items():
        sx(f"mkdir -p /workspace/{os.path.dirname(p)}")
        SR.stage_write(p, data.encode())
    sx("chmod +x /workspace/run-claude.sh; mkdir -p /workspace/gw")


def start_gateway():
    os.makedirs(RUN, exist_ok=True)
    os.makedirs(os.path.join(WS, "gw"), exist_ok=True)
    ph = "sk-pelican-gw-" + secrets.token_urlsafe(24)
    phf = os.path.join(RUN, "gw-placeholder")
    fd = os.open(phf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, ph.encode())
    os.close(fd)
    old = pids().get("gateway")
    if old:
        try:
            os.kill(old, signal.SIGTERM)
        except OSError:
            pass
    log = open(os.path.join(REC, "gateway.log"), "a")
    p = subprocess.Popen([sys.executable, os.path.join(ROOT, "gateway.py"), os.path.join(WS, "gw", "gw.sock"), phf],
                         stdout=log, stderr=log, start_new_session=True)
    save_pid("gateway", p.pid)
    time.sleep(1)
    return ph


def start_server():
    sx("test -f /tmp/app.pid && kill $(cat /tmp/app.pid) 2>/dev/null; rm -f /tmp/app.pid; true")
    time.sleep(0.5)
    detach("app-srv", "cd /workspace/stable-hearts && echo $$ > /tmp/app.pid && PORT=8080 exec node server.js > /tmp/app.log 2>&1")
    for _ in range(20):
        if "horses" in sx("wget -qO- http://127.0.0.1:8080/api/horses 2>/dev/null | head -c 60").stdout:
            return True
        time.sleep(0.5)
    return False


def start_pointer():
    """wayvnc + a host RFB client = a real virtual pointer, so clicks reach Firefox."""
    r = sh([FD, "watch", STAGE], env=DESK_ENV, timeout=60)
    out = r.stdout + r.stderr
    m = re.search(r"unix socket (\S+)", out) or re.search(r"port (\d+)", out)
    if r.returncode or not m:
        emit("show", "error", "pointer: no VNC endpoint (expected `VNC: unix socket PATH`)")
        return
    log = open(os.path.join(REC, "vncptr.log"), "a")
    p = subprocess.Popen([sys.executable, os.path.join(ROOT, "vncptr.py"), "serve", m.group(1)],
                         stdout=log, stderr=log, start_new_session=True)
    save_pid("vncptr", p.pid)
    time.sleep(1)


def setup():
    os.makedirs(FRAMES, exist_ok=True)
    os.makedirs(TUIREC, exist_ok=True)
    save_state(round=0, of=3, scores=[], fixes=[], phase="setup", started=time.time(), done=False, mode="tui",
               lanes={"coder": "Claude Code TUI (sonnet) in sandbox 'stage', left half",
                      "operator": "claude -p sonnet, op tool only, right half",
                      "judge": f"codex exec -m {SR.JUDGE_MODEL}"})
    status("setting up the stage sandbox: Firefox, app, gateway, TUI", "setup")
    SR.ensure_stage()
    copy_app()
    ph = start_gateway()
    write_home(ph)
    detach("relay", "exec node /workspace/relay.js > /tmp/relay.log 2>&1")
    detach("grim", GRIM)
    start_server()
    start_pointer()
    sh([FD, "run", STAGE, "foot", "-f", "DejaVu Sans Mono:size=9", "-T", "Claude Code (sandboxed)", "/workspace/run-claude.sh"], env=DESK_ENV)
    time.sleep(4)
    sh([FD, "run", STAGE, "/workspace/vendor/bin/ff", "http://127.0.0.1:8080/"], env=DESK_ENV)
    status("TUI and browser launching", "setup")


# ---------------- live frames ----------------
def frame_loop(stop):
    """Move grim frames out of the workspace, publish newest as live/frame.jpg (>=1 fps)."""
    src = os.path.join(WS, "rec")
    os.makedirs(TUIREC, exist_ok=True)
    while not stop.is_set():
        try:
            fs = sorted((f for f in os.listdir(src) if f.startswith("f-") and f.endswith(".png")),
                        key=lambda f: int(f.split("-")[2][:-4]))
        except OSError:
            fs = []
        if fs:
            for f in fs[:-1]:
                os.unlink(os.path.join(src, f))  # skip stale frames; keep only the newest
            f = fs[-1]
            jpg = os.path.join(TUIREC, f[:-4] + ".jpg")
            try:
                Image.open(os.path.join(src, f)).convert("RGB").save(jpg, quality=72)
            except OSError:
                stop.wait(0.3)
                continue
            os.unlink(os.path.join(src, f))
            shutil.copyfile(jpg, os.path.join(LIVE, "frame.tmp.jpg"))
            os.replace(os.path.join(LIVE, "frame.tmp.jpg"), os.path.join(LIVE, "frame.jpg"))
            publish("frame.jpg")
            save_state(frame_t=round(time.time(), 2), frame_n=len(os.listdir(TUIREC)))
        stop.wait(0.5)


def live():
    """Run only the frame publisher (foreground)."""
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    frame_loop(stop)


# ---------------- TUI driving ----------------
def vclick(x, y):
    r = sh([sys.executable, os.path.join(ROOT, "vncptr.py"), "click", str(x), str(y)], timeout=20)
    if r.returncode:
        sh([FD, "click", STAGE, str(x), str(y)], env=DESK_ENV)


def tui_type(text):
    """Click the left (TUI) half, type text, press Return."""
    vclick(320, 600)
    time.sleep(0.5)
    text = re.sub(r"\s+", " ", text).strip()
    for i in range(0, len(text), 400):
        sh([FD, "type", STAGE, text[i:i + 400]], env=DESK_ENV, timeout=300)
    time.sleep(0.5)
    sh([FD, "key", STAGE, "Return"], env=DESK_ENV)


def clear_round_file(n):
    """Drop a completion file left by an earlier run so it cannot satisfy the next wait."""
    sx(f"mkdir -p /workspace/status && rm -f /workspace/status/round-{int(n)}.txt")


def wait_round_file(n, timeout=15 * 60):
    # Read INSIDE the sandbox: the coder controls /workspace and could point this path
    # (a symlink) at a host file if we opened it from the host.
    p = f"/workspace/status/round-{int(n)}.txt"
    t0 = time.time()
    while time.time() - t0 < timeout:
        if sx(f"test -s {p}", 30).returncode == 0:
            time.sleep(2)
            return sx(f"head -c 2000 {p}", 30).stdout
        time.sleep(5)
    return None


def tui_tokens():
    """Sum usage from the TUI's session transcripts in /workspace/home."""
    tot = {"in": 0, "out": 0, "cache_read": 0, "cache_write": 0, "messages": 0}
    base = os.path.join(WS, "home", ".claude", "projects")
    for d, _, fs in os.walk(base):
        for f in fs:
            if not f.endswith(".jsonl"):
                continue
            for ln in open(os.path.join(d, f), errors="ignore"):
                try:
                    u = json.loads(ln).get("message", {}).get("usage")
                except (ValueError, AttributeError):
                    continue
                if u:
                    tot["messages"] += 1
                    tot["in"] += u.get("input_tokens", 0) or 0
                    tot["out"] += u.get("output_tokens", 0) or 0
                    tot["cache_read"] += u.get("cache_read_input_tokens", 0) or 0
                    tot["cache_write"] += u.get("cache_creation_input_tokens", 0) or 0
    return tot


ROUND1 = ("Round 1 of a live show. You are improving Stable Hearts (Tinder for horses) in /workspace/stable-hearts; "
          "a judge will score what a browser user sees. First run `node --test` and fix anything failing. "
          "Then check the chat flow in public/app.js and public/replies.js: after the user sends a message to a matched horse, "
          "a typing indicator shows, then the horse replies in character. Make the swipe card and match screen look polished on a "
          "narrow (640px wide) window. Keep the app working with `node server.js` (no new dependencies). Run the tests again. "
          "When done, write a 3-line summary to /workspace/status/round-1.txt with lines `TESTS: <passed>/<total>`, "
          "`CHANGED: <one sentence>`, `FILES: <files>`.")


def round_prompt(n, verdict, fixes, issues):
    s = [f"Round {n}. The judge scored the last round and said: {verdict}", "Fix these, most important first:"]
    s += [f"({i + 1}) {f}" for i, f in enumerate(fixes)]
    if issues:
        s += ["The browser operator also saw:"] + [f"- {x}" for x in issues[:4]]
    s += ["Keep swipe -> match -> chat working and tests passing (node --test). No new dependencies.",
          f"When done, write /workspace/status/round-{n}.txt with lines `TESTS: <passed>/<total>`, `CHANGED: <one sentence>`, `FILES: <files>`."]
    return " ".join(s)


def browser_reload():
    vclick(960, 73)  # empty tab-strip area of the browser
    time.sleep(0.3)
    sh([FD, "key", STAGE, "F5"], env=DESK_ENV)


def stage_tests():
    r = sx("cd /workspace/stable-hearts && node --test 2>&1 | tail -n 15", 180)
    p = re.search(r"[#ℹ] pass (\d+)", r.stdout)
    f = re.search(r"[#ℹ] fail (\d+)", r.stdout)
    return {"pass": int(p.group(1)) if p else None, "fail": int(f.group(1)) if f else None, "tail": r.stdout[-600:]}


def rounds(n_rounds, target):
    hist = []
    os.environ["OP_MIN_X"] = str(OP_MIN_X)
    prompt = ROUND1
    for rnd in range(1, n_rounds + 1):
        save_state(round=rnd, of=n_rounds, target=target)
        status(f"round {rnd}: judge's brief is being TYPED into the Claude Code TUI", "coder")
        emit("coder", "prompt", prompt, round=rnd)
        clear_round_file(rnd)
        tui_type(prompt)
        status(f"round {rnd}: Claude Code TUI is reading, editing and testing (left half)", "coder")
        summ = wait_round_file(rnd)
        emit("coder", "done", (summ or "no round file (timeout)").strip()[:400], round=rnd)
        tests = stage_tests()
        emit("coder", "tests", f"stage re-run: {tests['pass']} pass, {tests['fail']} fail", round=rnd,
             **{k: tests[k] for k in ("pass", "fail")})
        save_state(tests={k: tests[k] for k in ("pass", "fail")})
        start_server()
        browser_reload()
        time.sleep(2)
        rep, _ = SR.operator_session(rnd)
        coder_res = {"changed": summ or ""}
        score, verdict, fixes = SR.judge(rnd, rep, coder_res)
        st = load_state()
        save_state(scores=st.get("scores", []) + [score], fixes=fixes, verdict=verdict)
        hist.append({"round": rnd, "score": score, "verdict": verdict, "fixes": fixes, "tui_summary": summ,
                     "tests": {k: tests[k] for k in ("pass", "fail")}, "operator": rep, "tui_tokens": tui_tokens()})
        json.dump(hist, open(os.path.join(REC, "tui-history.json"), "w"), indent=1)
        if score >= target:
            status(f"score {score} >= {target}: show ends after round {rnd}", "done")
            break
        prompt = round_prompt(rnd + 1, verdict, fixes, rep.get("issues") or [])
    else:
        status(f"target {target} not reached after {n_rounds} rounds: show ends", "done")
    save_state(done=True, phase="done")
    json.dump({"tokens": SR.TOKENS, "tui": tui_tokens()}, open(os.path.join(REC, "tui-usage.json"), "w"), indent=1)
    return hist


def stop():
    p = pids()
    for k in ("gateway", "live", "vncptr"):
        if p.get(k):
            try:
                os.kill(p[k], signal.SIGTERM)
            except OSError:
                pass
    sx("pkill -f relay.js; pkill -f 'grim -c'; true")
    try:
        os.unlink(os.path.join(WS, "gw", "gw.sock"))  # gateway does not unlink on SIGTERM
    except OSError:
        pass


def ffrestart():
    """Sync vendor/bin/ff into the stage workspace and relaunch Firefox (to verify prefs on a fresh frame)."""
    # Write through the sandbox (pelican write), never host-side into the sandbox-owned tree
    # (a symlink planted there would redirect a host copyfile).
    SR.stage_write("vendor/bin/ff", open(os.path.join(ROOT, "vendor", "bin", "ff"), "rb").read())
    sx("chmod +x /workspace/vendor/bin/ff; pkill -9 -f '[f]irefox'; sleep 2; rm -f /tmp/ffhome/prof/lock /tmp/ffhome/prof/.parentlock; true")
    sh([FD, "run", STAGE, "/workspace/vendor/bin/ff", "http://127.0.0.1:8080/"], env=DESK_ENV)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["setup", "live", "rounds", "stop", "tokens", "ffrestart"])
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--target", type=int, default=9)
    a = ap.parse_args()
    if a.cmd == "setup":
        setup()
    elif a.cmd == "live":
        save_pid("live", os.getpid())
        live()
    elif a.cmd == "rounds":
        rounds(a.rounds, a.target)
    elif a.cmd == "stop":
        stop()
    elif a.cmd == "ffrestart":
        ffrestart()
    else:
        print(json.dumps(tui_tokens()))

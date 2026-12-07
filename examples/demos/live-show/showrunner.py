#!/usr/bin/env python3
"""Showrunner: coder (Claude Code in pelican `stable`) -> deploy into `stage`
-> operator (host `claude -p`, sonnet, op-only tools) -> judge (codex) -> loop.

usage: showrunner.py [--rounds N] [--target 9]
"""
import argparse, base64, io, json, os, re, subprocess, sys, tarfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from showlib import FRAMES, LIVE, REC, ROOT, STAGE, emit, redact, save_state, load_state  # noqa: E402

CODER = os.environ.get("SHOW_CODER", "stable")
CODER_WS = f"/var/lib/pelican/instances/{CODER}/workspace/stable-hearts"
FD = "/usr/local/bin/flock-desktop"
OP_MODEL = os.environ.get("SHOW_OP_MODEL", "sonnet")
JUDGE_MODEL = os.environ.get("SHOW_JUDGE_MODEL", "gpt-6.2-sol")
DESK_ENV = dict(os.environ, PELICAN_DESKTOP_IMAGE="desktop-web", PELICAN_DESKTOP_PROFILE="desktop")
TOKENS = {"coder": [], "operator": [], "judge": []}

FIRST_FEATURE = (
    "Next feature for Stable Hearts (/workspace/stable-hearts): make chat feel alive. "
    "When the user sends a message to a matched horse, show a short typing indicator, then the horse "
    "replies in character (use its temperament and favourite treat; vary the replies; never repeat the "
    "same line twice in a row). Keep replies client-side or via a small API, your choice. Add or update "
    "tests (node --test) for the reply generator and keep all existing tests passing. "
    "Run the tests. End your reply with exactly one line: `TESTS: <passed>/<total> passed` and one line "
    "`CHANGED: <one sentence>`."
)


def sh(cmd, timeout=120, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def status(text, phase=None, **kw):
    st = save_state(status=text, phase=phase or load_state().get("phase"), **kw)
    emit("show", "status", text, round=st.get("round"))


# ---------- auth: keep the gateway token fresh (never printed) ----------
def refresh_token():
    try:
        cred = json.load(open("/root/.claude/.credentials.json"))
        tok = cred.get("claudeAiOauth", {}).get("accessToken", "")
        if not tok:
            return False
        cur = open("/etc/pelican/claude.oauth").read().strip() if os.path.exists("/etc/pelican/claude.oauth") else ""
        if tok == cur:
            return False
        fd = os.open("/etc/pelican/claude.oauth.tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, tok.encode())
        os.close(fd)
        os.replace("/etc/pelican/claude.oauth.tmp", "/etc/pelican/claude.oauth")
        sh(["pelican", "config", "reload"])
        emit("show", "auth", "gateway OAuth token re-exported from host login (value not logged)")
        return True
    except Exception as e:  # noqa: BLE001
        emit("show", "auth", f"token refresh failed: {type(e).__name__}")
        return False


# ---------- stage desktop ----------
def stage_exec(script, timeout=120):
    return sh(["pelican", "exec", STAGE, "--", "sh", "-c", script], timeout=timeout)


def stage_write(path, data, append=False):
    cmd = ["pelican", "write", STAGE, path] + (["--append"] if append else [])
    r = subprocess.run(cmd, input=data, capture_output=True, timeout=120)
    if r.returncode:
        raise RuntimeError(f"pelican write {path}: {r.stderr.decode()[-200:]}")


def ensure_stage():
    r = sh([FD, "up", STAGE], timeout=180, env=DESK_ENV)
    if r.returncode:
        raise RuntimeError("stage up failed: " + r.stderr[-300:])
    if stage_exec("test -x /workspace/vendor/firefox/firefox && test -x /workspace/vendor/bin/ff").returncode:
        status("installing Firefox bundle into stage", "setup")
        vend = io.BytesIO()
        with tarfile.open(fileobj=vend, mode="w:gz") as t:
            for d in ("syslib", "bin"):
                t.add(os.path.join(ROOT, "vendor", d), arcname=d)
        stage_write("vend.tgz", vend.getvalue())
        data = open(os.path.join(ROOT, "vendor", "ff.tar.xz"), "rb").read()
        for i in range(0, len(data), 15_000_000):
            stage_write("ff.tar.xz", data[i:i + 15_000_000], append=i > 0)
        r = stage_exec("cd /workspace && mkdir -p vendor && tar -xzf vend.tgz -C vendor && tar -xJf ff.tar.xz -C vendor && rm -f vend.tgz ff.tar.xz", 300)
        if r.returncode:
            raise RuntimeError("firefox unpack failed: " + r.stderr[-300:])


def browser_running():
    return "firefox" in stage_exec("ps -o args 2>/dev/null || ps").stdout


def deploy(rnd):
    """Copy the coder's workspace into stage, run tests there, restart server + browser."""
    status(f"deploying round {rnd} build into sandbox '{STAGE}'", "deploy")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        t.add(CODER_WS, arcname=".", filter=lambda ti: None if re.search(r"(^|/)(node_modules|\.git)(/|$)", ti.name) else ti)
    stage_write("app.tgz.b64", base64.b64encode(buf.getvalue()))
    r = stage_exec("rm -rf /workspace/app && mkdir -p /workspace/app && base64 -d /workspace/app.tgz.b64 | tar -xz -C /workspace/app && rm /workspace/app.tgz.b64")
    if r.returncode:
        raise RuntimeError("deploy unpack failed: " + r.stderr[-300:])
    t = stage_exec("cd /workspace/app && node --test 2>&1 | tail -n 12", 180)
    out = t.stdout
    p = re.search(r"# pass (\d+)", out)
    f = re.search(r"# fail (\d+)", out)
    tests = {"pass": int(p.group(1)) if p else None, "fail": int(f.group(1)) if f else None}
    emit("coder", "tests", f"stage re-run: {tests['pass']} pass, {tests['fail']} fail", round=rnd, **tests)
    save_state(tests=tests)
    # restart the server (in-memory store => fresh deck each round)
    stage_exec("test -f /tmp/app.pid && kill $(cat /tmp/app.pid) 2>/dev/null; rm -f /tmp/app.pid; true")
    time.sleep(1)
    sh(["pelican", "exec", STAGE, "--detach", "--name", f"app-srv-r{rnd}-{int(time.time())%10000}", "--",
        "sh", "-c", "cd /workspace/app && echo $$ > /tmp/app.pid && PORT=8080 exec node server.js"])
    for _ in range(20):
        if '"horses"' in stage_exec("wget -qO- http://127.0.0.1:8080/api/horses 2>/dev/null | head -c 40").stdout:
            break
        time.sleep(0.5)
    if browser_running():
        sh([FD, "key", STAGE, "F5"], env=DESK_ENV)
    else:
        sh([FD, "run", STAGE, "/workspace/vendor/bin/ff", "--kiosk", "http://127.0.0.1:8080/"], env=DESK_ENV)
        time.sleep(15)
    time.sleep(3)
    return tests


# ---------- lanes ----------
def stream(cmd, lane, rnd, logpath, timeout, on_line, stdin=None):
    """Run cmd, feed each stdout/stderr line to on_line(kind, line), save a redacted log."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE, bufsize=1,
                            cwd=REC)
    if stdin is not None:
        proc.stdin.write(stdin)
        proc.stdin.close()
    log = open(logpath, "w")
    lock = threading.Lock()

    def pump(src, kind):
        for line in src:
            line = redact(line.rstrip("\n"))
            with lock:
                log.write(f"[{kind}] {line}\n")
                log.flush()
            try:
                on_line(kind, line)
            except Exception as e:  # noqa: BLE001
                emit(lane, "error", f"parser: {e}", round=rnd)

    ts = [threading.Thread(target=pump, args=(proc.stdout, "out"), daemon=True),
          threading.Thread(target=pump, args=(proc.stderr, "err"), daemon=True)]
    for t in ts:
        t.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        emit(lane, "error", f"timed out after {timeout}s", round=rnd)
    for t in ts:
        t.join(5)
    log.close()
    return proc.returncode


def coder_turn(rnd, prompt):
    status(f"round {rnd}: coder is working in sandbox '{CODER}'", "coder")
    emit("coder", "prompt", prompt, round=rnd)
    pf = os.path.join(REC, f"round-{rnd}-coder-prompt.txt")
    open(pf, "w").write(prompt)
    reply = []

    def on_line(kind, line):
        if not line.strip():
            return
        if kind == "out":
            reply.append(line)
            emit("coder", "say", line[:400], round=rnd)
        else:
            if re.search(r"(?i)token|usage", line):
                TOKENS["coder"].append(line[:300])
            emit("coder", "tool", line[:300], round=rnd)

    for attempt in (1, 2):
        reply.clear()
        rc = stream(["pelican", "turn", CODER, "--prompt-file", pf, "--timeout", "14m"], "coder", rnd,
                    os.path.join(REC, f"round-{rnd}-coder.log"), 15 * 60, on_line)
        text = "\n".join(reply)
        if rc == 0 or attempt == 2 or not re.search(r"(?i)401|unauthori|oauth|authenticat|expired", text + open(os.path.join(REC, f"round-{rnd}-coder.log")).read()):
            break
        emit("coder", "error", "turn failed with an auth error; refreshing token and retrying", round=rnd)
        refresh_token()
    m = re.search(r"TESTS:\s*(\d+)\s*/\s*(\d+)", text)
    ch = re.search(r"CHANGED:\s*(.+)", text)
    res = {"rc": rc, "tests_claimed": f"{m.group(1)}/{m.group(2)}" if m else None,
           "changed": ch.group(1).strip()[:300] if ch else (text.strip().splitlines() or [""])[-1][:300]}
    emit("coder", "done", f"turn exit {rc}; tests {res['tests_claimed']}; {res['changed']}", round=rnd, **res)
    return res


def operator_session(rnd):
    status(f"round {rnd}: operator is driving the sandboxed desktop", "operator")
    prompt = open(os.path.join(ROOT, "prompts", "operator.md")).read()
    op = os.path.join(ROOT, "op")
    cmd = ["claude", "-p", "--model", OP_MODEL, "--output-format", "stream-json", "--verbose",
           "--tools", "Bash,Read",
           "--allowedTools", f"Bash({op} *)", f"Read({FRAMES}/**)",
           "--permission-mode", "dontAsk", "--strict-mcp-config", "--setting-sources", "",
           "--no-session-persistence"]
    final = {"text": ""}

    def on_line(kind, line):
        if kind != "out":
            return
        try:
            ev = json.loads(line)
        except ValueError:
            return
        if ev.get("type") == "assistant":
            for b in ev.get("message", {}).get("content", []):
                if b.get("type") == "text" and b["text"].strip():
                    emit("operator", "think", b["text"].strip()[:400], round=rnd)
        elif ev.get("type") == "result":
            final["text"] = ev.get("result") or ""
            u = ev.get("usage") or {}
            TOKENS["operator"].append({"round": rnd, "in": u.get("input_tokens"), "out": u.get("output_tokens"),
                                       "cache_read": u.get("cache_read_input_tokens"), "cost_usd": ev.get("total_cost_usd"),
                                       "turns": ev.get("num_turns")})

    os.environ["SHOW_ROUND"] = str(rnd)  # op reads it; Popen inherits os.environ
    stream(cmd, "operator", rnd, os.path.join(REC, f"round-{rnd}-operator.log"), 12 * 60, on_line, stdin=prompt)
    rep = {}
    for ln in reversed(final["text"].strip().splitlines()):
        if ln.strip().startswith("{"):
            try:
                rep = json.loads(ln.strip())
                break
            except ValueError:
                pass
    emit("operator", "report", json.dumps(rep)[:600] if rep else final["text"][-400:], round=rnd)
    return rep, final["text"]


def judge(rnd, op_report, coder_res):
    status(f"round {rnd}: judge (codex {JUDGE_MODEL}) is scoring", "judge")
    steps_f = os.path.join(REC, f"round-{rnd}-steps.json")
    frames = [s["frame"] for s in json.load(open(steps_f))] if os.path.exists(steps_f) else []
    if not frames:
        frames = sorted(os.path.join(FRAMES, f) for f in os.listdir(FRAMES) if f.startswith(f"r{rnd}-"))[-6:]
    frames = [f for f in frames if os.path.exists(f)][:8]
    prompt = open(os.path.join(ROOT, "prompts", "judge.md")).read()
    prompt += f"\n\nOperator report: {json.dumps(op_report)}\nCoder summary: {coder_res.get('changed')}\n"
    out = os.path.join(REC, f"round-{rnd}-judge.txt")
    cmd = ["codex", "exec", "-m", JUDGE_MODEL, "-s", "read-only", "--skip-git-repo-check", "--ephemeral",
           "-C", REC, "-o", out]
    for f in frames:
        cmd += ["-i", f]
    cmd += ["--", prompt]

    def on_line(kind, line):
        if re.search(r"(?i)tokens used", line):
            TOKENS["judge"].append({"round": rnd, "line": line[:200]})

    emit("judge", "looking", f"reviewing {len(frames)} frames", round=rnd, frames=[os.path.basename(f) for f in frames])
    stream(cmd, "judge", rnd, os.path.join(REC, f"round-{rnd}-judge.log"), 8 * 60, on_line)
    raw = open(out).read() if os.path.exists(out) else ""
    m = re.search(r"\{.*\}", raw, re.S)
    try:
        res = json.loads(m.group(0)) if m else {}
    except ValueError:
        res = {}
    score = int(res.get("score", 0) or 0)
    fixes = [str(x) for x in res.get("fixes", [])][:5]
    emit("judge", "score", f"{score}/10 - {res.get('verdict', '')}", round=rnd, score=score, fixes=fixes)
    return score, res.get("verdict", ""), fixes


def fixes_prompt(rnd, fixes, verdict, op_report):
    issues = op_report.get("issues") or []
    lines = [f"Round {rnd} review of Stable Hearts (/workspace/stable-hearts) from a judge who saw real browser screenshots.",
             f"Verdict: {verdict}", "Fix these, most important first:"]
    lines += [f"{i + 1}. {f}" for i, f in enumerate(fixes)]
    if issues:
        lines += ["The operator who clicked through the app also reported:"] + [f"- {x}" for x in issues[:5]]
    lines += ["Keep the swipe -> match -> chat flow working, keep existing tests passing, add tests where it makes sense, run them.",
              "End your reply with exactly one line `TESTS: <passed>/<total> passed` and one line `CHANGED: <one sentence>`."]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--target", type=int, default=9)
    a = ap.parse_args()
    os.makedirs(FRAMES, exist_ok=True)
    t0 = time.time()
    save_state(round=0, of=a.rounds, scores=[], fixes=[], phase="setup", started=t0, done=False,
               lanes={"coder": f"Claude Code in pelican '{CODER}'", "operator": f"claude -p --model {OP_MODEL} (op tool only) on '{STAGE}'",
                      "judge": f"codex exec -m {JUDGE_MODEL}"})
    status("setting up the stage sandbox", "setup")
    refresh_token()
    ensure_stage()
    prompt, history = FIRST_FEATURE, []
    for rnd in range(1, a.rounds + 1):
        save_state(round=rnd)
        refresh_token()
        coder = coder_turn(rnd, prompt)
        tests = deploy(rnd)
        rep, _ = operator_session(rnd)
        score, verdict, fixes = judge(rnd, rep, coder)
        st = load_state()
        scores = st.get("scores", []) + [score]
        history.append({"round": rnd, "score": score, "verdict": verdict, "fixes": fixes, "coder": coder,
                        "tests": tests, "operator": rep})
        save_state(scores=scores, fixes=fixes, verdict=verdict)
        json.dump(history, open(os.path.join(REC, "history.json"), "w"), indent=1)
        if score >= a.target:
            status(f"score {score} >= {a.target}: show ends after round {rnd}", "done")
            break
        prompt = fixes_prompt(rnd, fixes, verdict, rep)
    json.dump({"tokens": TOKENS, "seconds": round(time.time() - t0)}, open(os.path.join(REC, "usage.json"), "w"), indent=1)
    status("show over; building the recording", "wrap")
    subprocess.run([sys.executable, os.path.join(ROOT, "wrapup.py")])
    save_state(done=True)
    status("show over. Recording and summary written.", "done")


if __name__ == "__main__":
    main()

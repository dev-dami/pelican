#!/usr/bin/env python3
"""Build operator.gif (<= 4 MB) from every kept frame and write summary.md."""
import json, os, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from showlib import FRAMES, REC, ROOT, redact  # noqa: E402

LIMIT = 4 * 1024 * 1024


def build_gif():
    frames = sorted(f for f in os.listdir(FRAMES) if f.endswith(".png"))
    if not frames:
        return None, 0
    out = os.path.join(ROOT, "operator.gif")
    for width, fps, step in ((720, 2, 1), (640, 2, 1), (560, 2, 2), (480, 2, 2), (400, 2, 3), (320, 2, 4)):
        pick = frames[::step]
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as lst:
            for f in pick:
                lst.write(f"file '{os.path.join(FRAMES, f)}'\nduration {1 / fps}\n")
            lst.write(f"file '{os.path.join(FRAMES, pick[-1])}'\n")
        vf = f"scale={width}:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle"
        r = subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst.name,
                            "-vf", vf, "-loop", "0", out], check=False)
        os.unlink(lst.name)
        ok = r.returncode == 0 and os.path.exists(out) and 0 < os.path.getsize(out) <= LIMIT
        if ok:
            return out, len(pick)
        if os.path.exists(out):
            os.unlink(out)  # failed or oversized candidate: never leave it as the result
    return None, 0


def main():
    gif, n = build_gif()
    def load_rec(*names, default):
        for name in names:
            path = os.path.join(REC, name)
            if os.path.exists(path):
                return json.load(open(path))
        return default

    hist = load_rec("tui-history.json", "history.json", default=[])
    usage = load_rec("tui-usage.json", "usage.json", default={})
    nframes = len([f for f in os.listdir(FRAMES) if f.endswith(".png")]) if os.path.isdir(FRAMES) else 0
    L = ["# Live show summary", "",
         "Three agents, three jobs, all sandboxed: one codes, one drives the screen, one judges, and they loop until it's good.", "",
         "| Round | Score | Tests (stage re-run) | Coder changed | Operator steps |", "|---|---|---|---|---|"]
    for h in hist:
        t = h.get("tests") or {}
        L.append(f"| {h['round']} | {h['score']}/10 | {t.get('pass')} pass / {t.get('fail')} fail | "
                 f"{(h['coder'].get('changed') or '').replace('|', '/')} | {', '.join((h.get('operator') or {}).get('done', []))} |")
    L += ["", "## Judge verdicts and fixes"]
    for h in hist:
        L += [f"### Round {h['round']}: {h['score']}/10", h.get("verdict", "")]
        L += [f"- {f}" for f in h.get("fixes", [])]
        iss = (h.get("operator") or {}).get("issues") or []
        if iss:
            L += ["", "Operator saw:"] + [f"- {x}" for x in iss]
        L.append("")
    L += ["## Tokens and time",
          f"- Wall time: {usage.get('seconds', '?')} s",
          f"- Operator (claude -p sonnet): {json.dumps(usage.get('tokens', {}).get('operator', []))}",
          f"- Judge (codex): {json.dumps(usage.get('tokens', {}).get('judge', []))}",
          f"- Coder (pelican turn stderr usage lines): {json.dumps(usage.get('tokens', {}).get('coder', [])[-6:])}",
          "", "## Recording",
          f"- {nframes} desktop frames kept in `recordings/frames/`",
          f"- `operator.gif`: {n} frames, {os.path.getsize(gif) // 1024 if gif and os.path.exists(gif) else 0} KiB" if gif else "- no gif",
          "- Logs per lane and round: `recordings/round-N-{coder,operator,judge}.log` (redacted)"]
    open(os.path.join(ROOT, "summary.md"), "w").write(redact("\n".join(L)) + "\n")


if __name__ == "__main__":
    main()

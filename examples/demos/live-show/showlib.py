"""Shared helpers for the live show: events, state, redaction, publishing."""
import json, os, re, shutil, tempfile, time, fcntl

ROOT = os.path.dirname(os.path.abspath(__file__))
LIVE = os.path.join(ROOT, "live")
REC = os.path.join(ROOT, "recordings")
FRAMES = os.path.join(REC, "frames")
PUB_FILE = os.path.join(ROOT, ".pubdir")  # path of the served share dir (one line)
STAGE = os.environ.get("SHOW_STAGE", "stage")

_SECRET_PATTERNS = [
    (re.compile(r"sk-ant-[A-Za-z0-9_\-]{6,}"), "sk-ant-[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer\s+)?[^\s\"',]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(x-api-key\s*[:=]\s*)[^\s\"',]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\"?(access|refresh)_?token\"?\s*[:=]\s*\"?)[^\s\"',]+"), r"\1[REDACTED]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})"), "[REDACTED-GH]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "[REDACTED-JWT]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}"), "sk-[REDACTED]"),
]


def redact(s):
    if not isinstance(s, str):
        return s
    for pat, rep in _SECRET_PATTERNS:
        s = pat.sub(rep, s)
    return s


def _redact_obj(o):
    if isinstance(o, str):
        return redact(o)
    if isinstance(o, dict):
        return {k: _redact_obj(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_redact_obj(v) for v in o]
    return o


def pubdir():
    try:
        with open(PUB_FILE) as f:
            p = f.read().strip()
        return p if p and os.path.isdir(p) else None
    except OSError:
        return None


def publish(*rel):
    """Copy files from live/ to the served share dir (share snapshots, so we push)."""
    p = pubdir()
    if not p:
        return
    for r in rel:
        src = os.path.join(LIVE, r)
        if not os.path.exists(src):
            continue
        dst = os.path.join(p, r)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dst), prefix=".pub-")
        os.close(fd)
        try:
            shutil.copyfile(src, tmp)
            os.chmod(tmp, 0o644)
            os.replace(tmp, dst)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def emit(lane, kind, text="", **extra):
    ev = {"t": round(time.time(), 2), "lane": lane, "kind": kind, "text": text}
    ev.update(extra)
    ev = _redact_obj(ev)
    os.makedirs(LIVE, exist_ok=True)
    path = os.path.join(LIVE, "events.jsonl")
    with open(path, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(json.dumps(ev) + "\n")
    publish("events.jsonl")
    return ev


def load_state():
    try:
        with open(os.path.join(LIVE, "state.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(**kw):
    os.makedirs(LIVE, exist_ok=True)
    with open(os.path.join(LIVE, "state.lock"), "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)  # serialize read-modify-write across processes
        st = load_state()
        st.update(_redact_obj(kw))
        st["updated"] = round(time.time(), 2)
        fd, tmp = tempfile.mkstemp(dir=LIVE, prefix=".state-")
        with os.fdopen(fd, "w") as f:
            json.dump(st, f)
        os.replace(tmp, os.path.join(LIVE, "state.json"))
        publish("state.json")
    return st

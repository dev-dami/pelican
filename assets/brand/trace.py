"""trace.py SRC OUTDIR: logo image (dark ink on light ground) -> SVG + PNG brand assets.
Marching squares on the ink coverage with linear edge interpolation, loops linked, RDP-simplified."""
import sys, os, numpy as np
sys.setrecursionlimit(100000)
from PIL import Image, ImageDraw, ImageChops

src, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
im = Image.open(src).convert("RGB")
g = np.asarray(im.convert("L"), dtype=np.float64)
bg = np.median(g[:20, :20]); ink = np.percentile(g, 0.5)
a = np.clip(((bg - g) / (bg - ink) - 0.12) / 0.76, 0, 1)   # ink coverage 0..1, compression speckle cut
H, W = a.shape
cols = np.where(a.max(0) > 0.5)[0]; rows = np.where(a.max(1) > 0.5)[0]
gaps = np.where(np.diff(cols) > 20)[0]
MARK = (cols[0], cols[gaps[0]]); WORD = (cols[gaps[0] + 1], cols[-1]); Y = (rows[0], rows[-1])

def trace(cov, t=0.5):
    p = np.pad(cov, 1)                                     # closed loops at borders
    tl, tr, br, bl = p[:-1, :-1], p[:-1, 1:], p[1:, 1:], p[1:, :-1]
    idx = (tl > t) * 8 + (tr > t) * 4 + (br > t) * 2 + (bl > t) * 1
    def lerp(v0, v1):
        d = v1 - v0
        return np.where(np.abs(d) < 1e-9, 0.5, (t - v0) / np.where(np.abs(d) < 1e-9, 1, d))
    # edge points: top, right, bottom, left of each cell (x, y) in padded coords
    ys, xs = np.mgrid[0:idx.shape[0], 0:idx.shape[1]].astype(np.float64)
    E = {"T": (xs + lerp(tl, tr), ys), "R": (xs + 1, ys + lerp(tr, br)),
         "B": (xs + lerp(bl, br), ys + 1), "L": (xs, ys + lerp(tl, bl))}
    # segments oriented so ink is on the left... orientation not needed for evenodd
    table = {1: ["LB"], 2: ["BR"], 3: ["LR"], 4: ["TR"], 5: ["LT", "BR"], 6: ["TB"], 7: ["LT"],
             8: ["LT"], 9: ["TB"], 10: ["TR", "LB"], 11: ["TR"], 12: ["LR"], 13: ["BR"], 14: ["LB"]}
    def key(e, y, x):                                       # shared edge id between neighbours
        return {"T": ("h", y, x), "B": ("h", y + 1, x), "L": ("v", y, x), "R": ("v", y, x + 1)}[e]
    adj, pos = {}, {}
    for c, segs in table.items():
        yy, xx = np.nonzero(idx == c)
        for s in segs:
            e0, e1 = s[0], s[1]
            for y, x in zip(yy.tolist(), xx.tolist()):
                k0, k1 = key(e0, y, x), key(e1, y, x)
                pos[k0] = (E[e0][0][y, x] - 1, E[e0][1][y, x] - 1)
                pos[k1] = (E[e1][0][y, x] - 1, E[e1][1][y, x] - 1)
                adj.setdefault(k0, []).append(k1); adj.setdefault(k1, []).append(k0)
    loops, seen = [], set()
    for k in adj:
        if k in seen: continue
        loop, prev, cur = [], None, k
        while cur not in seen:
            seen.add(cur); loop.append(pos[cur])
            nx = [n for n in adj[cur] if n != prev and n not in seen]
            if not nx: break
            prev, cur = cur, nx[0]
        if len(loop) > 8: loops.append(np.array(loop))
    return loops

def rdp(pts, eps):
    if len(pts) < 3: return pts
    a_, b_ = pts[0], pts[-1]; d = b_ - a_; n = np.hypot(*d)
    q = pts - a_
    dist = np.abs(d[0] * q[:, 1] - d[1] * q[:, 0]) / n if n > 1e-9 else np.hypot(q[:, 0], q[:, 1])
    i = int(np.argmax(dist))
    if dist[i] > eps:
        return np.vstack([rdp(pts[:i + 1], eps)[:-1], rdp(pts[i:], eps)])
    return np.array([a_, b_])

def simplify(loop, eps=0.12):
    i = int(np.argmax(loop[:, 0]))                          # split a closed loop at two far points
    j = int(np.argmin(loop[:, 0]))
    i, j = sorted((i, j))
    p1 = rdp(loop[i:j + 1], eps); p2 = rdp(np.vstack([loop[j:], loop[:i + 1]]), eps)
    return np.vstack([p1[:-1], p2[:-1]])

def svg(loops, box, fill, pad=0):
    x0, y0, x1, y1 = box
    w, h = x1 - x0 + 2 * pad, y1 - y0 + 2 * pad
    d = " ".join("M" + " L".join(f"{x - x0 + pad:.2f} {y - y0 + pad:.2f}" for x, y in l) + "Z" for l in loops)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {h:.0f}" width="{w:.0f}" height="{h:.0f}">'
            f'<path fill="{fill}" fill-rule="evenodd" d="{d}"/></svg>\n')

def raster(loops, size, scale=1):
    m = Image.new("1", size, 0)
    for l in loops:
        t = Image.new("1", size, 0)
        ImageDraw.Draw(t).polygon([(x * scale, y * scale) for x, y in l], fill=1)
        m = ImageChops.logical_xor(m, t)
    return np.asarray(m)

loops = [simplify(l) for l in trace(a)]
ref = a > 0.5
got = raster(loops, (W, H))
iou = (ref & got).sum() / (ref | got).sum()
print(f"loops {len(loops)}  points {sum(len(l) for l in loops)}  IoU vs source {iou:.4f}")
in_box = lambda l, b: b[0] - 2 <= l[:, 0].min() and l[:, 0].max() <= b[1] + 2
mark = [l for l in loops if in_box(l, MARK)]
pad = 2
full_box = (MARK[0] - pad, Y[0] - pad, WORD[1] + pad, Y[1] + pad)
mark_box = (MARK[0] - pad, Y[0] - pad, MARK[1] + pad, Y[1] + pad)
for name, ls, box in [("pelican-logo", loops, full_box), ("pelican-mark", mark, mark_box)]:
    for suf, fill in [("", "#111111"), ("-white", "#ffffff"), ("-blue", "#58a6ff")]:
        open(f"{out}/{name}{suf}.svg", "w").write(svg(ls, box, fill))
# PNGs from the source coverage (keeps its own anti-aliasing), cropped, transparent
def png(box, rgb, path, height):
    x0, y0, x1, y1 = [int(v) for v in box]
    al = Image.fromarray((a[y0:y1 + 1, x0:x1 + 1] * 255).astype(np.uint8))
    img = Image.new("RGBA", al.size, rgb + (0,)); img.putalpha(al)
    img = img.resize((round(img.width * height / img.height), height), Image.LANCZOS)
    img.save(path)
for name, box in [("pelican-logo", full_box), ("pelican-mark", mark_box)]:
    for suf, rgb in [("", (17, 17, 17)), ("-white", (255, 255, 255)), ("-blue", (88, 166, 255))]:
        png(box, rgb, f"{out}/{name}{suf}.png", 512 if name == "pelican-mark" else 256)
# square icons: mark centred on dark ground and on light ground
x0, y0, x1, y1 = [int(v) for v in mark_box]
al = Image.fromarray((a[y0:y1 + 1, x0:x1 + 1] * 255).astype(np.uint8))
for ground, inkc, suf in [((13, 15, 20), (255, 255, 255), "dark"), ((254, 248, 243), (17, 17, 17), "light")]:
    S = 1024; ic = Image.new("RGB", (S, S), ground)
    sc = 0.72 * S / max(al.size); m = al.resize((round(al.width * sc), round(al.height * sc)), Image.LANCZOS)
    ic.paste(Image.new("RGB", m.size, inkc), ((S - m.width) // 2, (S - m.height) // 2), m)
    pass
    for n in (512, 180, 32):
        ic.resize((n, n), Image.LANCZOS).save(f"{out}/pelican-icon-{suf}-{n}.png")
ic.resize((32, 32), Image.LANCZOS)
Image.open(f"{out}/pelican-icon-dark.png").save(f"{out}/favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
print("mark box", mark_box, "logo box", full_box)

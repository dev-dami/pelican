# Pelican brand marks

| File | Use |
|---|---|
| `pelican-logo.svg` / `.png` | mark + wordmark, ink `#111111`, for light backgrounds |
| `pelican-logo-white.svg` / `.png` | the same, white, for dark backgrounds |
| `pelican-logo-blue.svg` / `.png` | the same in the accent blue `#58a6ff` |
| `pelican-mark*.svg` / `.png` | the pelican alone, same three colours |
| `pelican-icon-dark-*.png`, `pelican-icon-light-*.png` | square app icons (512, 180, 32) |
| `favicon.ico` | 16, 32 and 48 px |

Colours: ink `#111111`, paper `#FEF8F3`, night `#0D0F14`, accent `#58A6FF`.

Keep clear space around the logo of at least the height of the wordmark's
`e`. Don't recolour parts of the mark separately, stretch it, or add effects.

The SVGs are traced from the master artwork with `trace.py` (marching squares,
no dependencies beyond numpy and Pillow): `python3 trace.py <logo image> <out dir>`.

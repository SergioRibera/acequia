# acequia logo guidelines

## The mark

**Partidor.** In an acequia, the *partidor* splits the water into fair shares.
Four plots turn around a source; the gutters between them are the channels,
and the large inner corners form a swirl, so the flow leaves the source and
spreads. It stands for the product: a network shared out by rules, with no
hierarchical centre.

Geometry (256-unit canvas): 24-unit margin, plots 72 × 116 with a 20-unit
gutter, corner radius 12 outside and 30 on the corner that faces the source,
source radius 18. The small-size cut (`acequia-symbol-small.svg`) uses a
30-unit gutter, radii 10/26 and a 20-unit source so channels stay open.

Wordmark: "acequia" in Inter (SIL OFL 1.1) at weight 620, tracking −12 units,
converted to outlines. Masters contain no live text.

## Files

| File | Use |
|---|---|
| `final/acequia-symbol.svg` | Symbol, 32 px and up |
| `final/acequia-symbol-small.svg` | Symbol below 32 px (favicons, tray icons) |
| `final/acequia-horizontal.svg` | Primary lockup |
| `final/acequia-stacked.svg` | Square or narrow spaces |
| `final/acequia-wordmark.svg` | Where the symbol already appears nearby |
| `*-dark.svg` | On dark backgrounds (Tinta or darker) |
| `*-black.svg`, `*-white.svg` | One-colour reproduction |
| `exports/symbol/` | favicon.ico/svg, PNG icons, app icon (rounded and maskable), webmanifest, `<head>` snippet |
| `exports/horizontal/` | Mono SVGs and 1200 px PNGs of the primary lockup |

`build.py` regenerates every master from `gen.py` (symbol geometry) and
`wordmark.py` (outlines; needs fontTools and the Inter variable font).

## Colour

| Name | HEX | RGB | CMYK (approx.) | Role |
|---|---|---|---|---|
| Surco | `#0B5D4B` | 11 93 75 | 88 0 19 64 | Plots, primary brand colour |
| Fuente | `#1FB5A1` | 31 181 161 | 83 0 11 29 | Source dot only |
| Tinta | `#0F1F1B` | 15 31 27 | 52 0 13 88 | Wordmark, dark backgrounds |
| Surco claro | `#DDEFE9` | 221 239 233 | — | Plots on dark |
| Fuente viva | `#2DD4BF` | 45 212 191 | — | Source on dark |
| Papel | `#F4F7F6` | 244 247 246 | — | Wordmark on dark |

Contrast (WCAG): Surco on white 7.8:1, Tinta on white 17.0:1, Surco claro on
Tinta 14.3:1, Fuente viva on Tinta 9.2:1. Fuente on white is 2.6:1, so it is
never used for text or as the only colour of the mark. CMYK values are naive
conversions; match print against a physical swatch before production.
Pantone matches are not specified yet.

## Clear space and minimum size

- Clear space on every side: the short side of a plot (72 units on the
  256-unit symbol, i.e. 28% of the symbol height). Nothing enters it.
- Symbol: 16 px minimum; use the small-size cut below 32 px.
- Horizontal lockup: 96 px wide minimum. Stacked: 64 px wide minimum.

## Backgrounds

- Colour masters on white, Papel or light neutrals.
- Dark masters on Tinta, black or dark photography with enough contrast.
- One-colour masters (black, white, Surco) for single-ink printing, embroidery,
  engraving and monochrome UI such as system tray icons.

## Misuse

- Do not rotate, mirror or skew the symbol; the swirl turns clockwise.
- Do not recolour the plots individually or add gradients, shadows or outlines.
- Do not move the source off centre or change its size.
- Do not close the gutters or change the plot proportions.
- Do not retype the wordmark in another font or set it as live text.
- Do not place the colour master on mid-tone or busy backgrounds.

## Status

Trademark clearance has not been done. Run a professional trademark search
(and a reverse image search) before public launch.

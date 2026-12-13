# Writes the acequia logo masters from gen.py geometry and wordmark paths.
import subprocess, sys
from gen import rrect

F = "/nix/store/35vk7p1yhsnndrjrh4p5nmzm0w45l2b0-inter-4.1/share/fonts/truetype/InterVariable.ttf"
WEIGHT = "620"

PALETTES = {
    # plots, source, wordmark
    "color": ("#0B5D4B", "#1FB5A1", "#0F1F1B"),
    "dark":  ("#DDEFE9", "#2DD4BF", "#F4F7F6"),
    "black": ("#000000", "#000000", "#000000"),
    "white": ("#FFFFFF", "#FFFFFF", "#FFFFFF"),
}
MAIN = dict(gap=20, short=72, small_r=12, big_r=30, src_r=18, margin=24)
SMALL = dict(gap=30, short=66, small_r=10, big_r=26, src_r=20, margin=16)

def symbol_elems(p, plots, source, dx=0, dy=0, s=1.0):
    size = 256 - 2 * p["margin"]
    long_ = size - p["short"] - p["gap"]
    a, b = p["margin"], 256 - p["margin"]
    sh, sr, br = p["short"], p["small_r"], p["big_r"]
    paths = [
        rrect(a, a, long_, sh, (sr, sr, br, sr)),
        rrect(b - sh, a, sh, long_, (sr, sr, sr, br)),
        rrect(b - long_, b - sh, long_, sh, (br, sr, sr, sr)),
        rrect(a, b - long_, sh, long_, (sr, br, sr, sr)),
    ]
    g = f'<g transform="translate({dx} {dy}) scale({s})">' if (dx or dy or s != 1) else "<g>"
    body = "".join(f'<path fill="{plots}" d="{d}"/>' for d in paths)
    return f'{g}{body}<circle fill="{source}" cx="128" cy="128" r="{p["src_r"]}"/></g>'

def words(xh, ox, baseline):
    return subprocess.run([sys.executable, "wordmark.py", F, WEIGHT, "draw", str(xh), str(ox), str(baseline)],
                          capture_output=True, text=True, check=True).stdout.strip()

def svg(w, h, inner):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}">\n'
            f'  <title>acequia</title>\n  {inner}\n</svg>\n')

def write(name, content):
    with open(name, "w") as f:
        f.write(content)

WORD_H = words(88, 276, 172)       # horizontal: x-height band centred on the symbol
WORD_S = words(56, 24, 324)        # stacked: below the symbol

for pal, (plots, source, ink) in PALETTES.items():
    sfx = "" if pal == "color" else f"-{pal}"
    write(f"final/acequia-symbol{sfx}.svg", svg(256, 256, symbol_elems(MAIN, plots, source)))
    write(f"final/acequia-symbol-small{sfx}.svg", svg(256, 256, symbol_elems(SMALL, plots, source)))
    write(f"final/acequia-horizontal{sfx}.svg",
          svg(906, 256, symbol_elems(MAIN, plots, source) + f'<path fill="{ink}" d="{WORD_H}"/>'))
    write(f"final/acequia-stacked{sfx}.svg",
          svg(434, 376, symbol_elems(MAIN, plots, source, dx=89) + f'<path fill="{ink}" d="{WORD_S}"/>'))
    write(f"final/acequia-wordmark{sfx}.svg", svg(709, 256, f'<path fill="{ink}" d="{words(96, 24, 176)}"/>'))

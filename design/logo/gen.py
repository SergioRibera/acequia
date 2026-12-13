# Generates the Partidor symbol: four plots in a pinwheel around a source.
# Each plot gets a large radius on the corner that faces the source, so the
# central opening reads as a swirl.
import sys

def rrect(x, y, w, h, r):
    """Rounded rect path with per-corner radii r = (tl, tr, br, bl)."""
    tl, tr, br, bl = r
    return (f"M{x+tl} {y} H{x+w-tr} A{tr} {tr} 0 0 1 {x+w} {y+tr} "
            f"V{y+h-br} A{br} {br} 0 0 1 {x+w-br} {y+h} H{x+bl} "
            f"A{bl} {bl} 0 0 1 {x} {y+h-bl} V{y+tl} A{tl} {tl} 0 0 1 {x+tl} {y} Z")

def symbol(gap, short, small_r, big_r, src_r, margin=24, fill="#000"):
    size = 256 - 2 * margin
    long_ = size - short - gap
    a, b = margin, 256 - margin
    plots = [
        rrect(a, a, long_, short, (small_r, small_r, big_r, small_r)),                 # top: inner corner bottom-right
        rrect(b - short, a, short, long_, (small_r, small_r, small_r, big_r)),         # right: bottom-left
        rrect(b - long_, b - short, long_, short, (big_r, small_r, small_r, small_r)), # bottom: top-left
        rrect(a, b - long_, short, long_, (small_r, big_r, small_r, small_r)),         # left: top-right
    ]
    body = "\n  ".join(f'<path d="{p}"/>' for p in plots)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" fill="{fill}">\n'
            f'  <title>acequia</title>\n  {body}\n'
            f'  <circle cx="128" cy="128" r="{src_r}"/>\n</svg>\n')

if __name__ == "__main__":
    variant = sys.argv[1]
    if variant == "main":
        print(symbol(gap=20, short=72, small_r=12, big_r=30, src_r=18), end="")
    elif variant == "small":
        # Wider gutters and a bigger source so the channels stay open at 16-32 px.
        print(symbol(gap=30, short=66, small_r=10, big_r=26, src_r=20, margin=16), end="")

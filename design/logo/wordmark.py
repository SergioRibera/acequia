# Builds the "acequia" wordmark as outlined paths from Inter (OFL 1.1) at a
# fixed weight, with GPOS-free spacing: advances plus manual tracking.
import sys
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

FONT, WEIGHT, TEXT = sys.argv[1], float(sys.argv[2]), "acequia"
TRACK = -12  # font units; tightens the default spacing slightly for display size

font = instantiateVariableFont(TTFont(FONT), {"wght": WEIGHT, "opsz": 32} if "opsz" in [a.axisTag for a in TTFont(FONT)["fvar"].axes] else {"wght": WEIGHT})
gs, cmap, hmtx = font.getGlyphSet(), font.getBestCmap(), font["hmtx"]
upm = font["head"].unitsPerEm
xh = font["OS/2"].sxHeight

def outline(scale, ox, baseline):
    """Path data for TEXT with x-height mapped to `scale` units per font unit."""
    pen = SVGPathPen(gs)
    x = 0
    for ch in TEXT:
        name = cmap[ord(ch)]
        tp = TransformPen(pen, (scale, 0, 0, -scale, ox + x * scale, baseline))
        gs[name].draw(tp)
        x += hmtx[name][0] + TRACK
    return pen.getCommands(), (x - TRACK) * scale

if __name__ == "__main__":
    mode, xh_px = sys.argv[3], float(sys.argv[4])
    scale = xh_px / xh
    if mode == "measure":
        print(outline(scale, 0, 0)[1], font["OS/2"].sTypoAscender * scale, xh_px)
    else:
        ox, baseline = float(sys.argv[5]), float(sys.argv[6])
        print(outline(scale, ox, baseline)[0])

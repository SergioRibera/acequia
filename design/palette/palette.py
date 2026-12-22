# Builds the acequia colour primitives (OKLCH ramps anchored on the logo
# colours), maps the semantic roles for light and dark, checks contrast and
# writes tokens.json + palette.svg.
import json, math

def srgb_to_lin(c): return c/12.92 if c <= 0.04045 else ((c+0.055)/1.055)**2.4
def lin_to_srgb(c): return 12.92*c if c <= 0.0031308 else 1.055*c**(1/2.4)-0.055
def hex_to_rgb(h): return [int(h[i:i+2],16)/255 for i in (1,3,5)]
def rgb_to_hex(rgb): return "#" + "".join(f"{round(max(0,min(1,c))*255):02X}" for c in rgb)

def rgb_to_oklch(h):
    r,g,b = [srgb_to_lin(c) for c in hex_to_rgb(h)]
    l = 0.4122214708*r+0.5363325363*g+0.0514459929*b
    m = 0.2119034982*r+0.6806995451*g+0.1073969566*b
    s = 0.0883024619*r+0.2817188376*g+0.6299787005*b
    l,m,s = [x**(1/3) for x in (l,m,s)]
    L = 0.2104542553*l+0.7936177850*m-0.0040720468*s
    a = 1.9779984951*l-2.4285922050*m+0.4505937099*s
    bb = 0.0259040371*l+0.7827717662*m-0.8086757660*s
    return L, math.hypot(a,bb), math.degrees(math.atan2(bb,a)) % 360

def oklch_to_hex(L, C, H):
    # Reduce chroma until the colour fits in sRGB.
    for _ in range(60):
        a, b = C*math.cos(math.radians(H)), C*math.sin(math.radians(H))
        l = (L+0.3963377774*a+0.2158037573*b)**3
        m = (L-0.1055613458*a-0.0638541728*b)**3
        s = (L-0.0894841775*a-1.2914855480*b)**3
        rgb = [4.0767416621*l-3.3077115913*m+0.2309699292*s,
               -1.2684380046*l+2.6097574011*m-0.3413193965*s,
               -0.0041960863*l-0.7034186147*m+1.7076147010*s]
        if all(-1e-4 <= c <= 1+1e-4 for c in rgb):
            return rgb_to_hex([lin_to_srgb(max(0,c)) for c in rgb])
        C *= 0.95
    return rgb_to_hex([lin_to_srgb(max(0,min(1,c))) for c in rgb])

def lum(h):
    r,g,b = [srgb_to_lin(c) for c in hex_to_rgb(h)]
    return 0.2126*r+0.7152*g+0.0722*b
def contrast(a,b):
    x,y = sorted([lum(a),lum(b)], reverse=True)
    return (x+0.05)/(y+0.05)

STEPS = [50,100,200,300,400,500,600,700,800,900,950]
LIGHTNESS = dict(zip(STEPS,[0.975,0.945,0.885,0.80,0.71,0.62,0.53,0.45,0.37,0.28,0.20]))
# Chroma peaks mid-ramp and fades toward white and black.
def chroma_curve(peak, step):
    t = {50:0.18,100:0.3,200:0.5,300:0.75,400:0.92,500:1,600:1,700:0.92,800:0.8,900:0.62,950:0.5}[step]
    return peak*t

def ramp(hue, peak, anchors={}):
    out = {s: oklch_to_hex(LIGHTNESS[s], chroma_curve(peak,s), hue) for s in STEPS}
    out.update(anchors)  # logo colours replace the nearest generated step exactly
    return out

surco_L, surco_C, surco_H = rgb_to_oklch("#0B5D4B")
fuente_L, fuente_C, fuente_H = rgb_to_oklch("#1FB5A1")

PRIM = {
    # Neutrals tinted toward the brand hue so greys belong to the family.
    "tierra": ramp(surco_H, 0.014, {950: "#0F1F1B"}),
    "surco":  ramp(surco_H, 0.11,  {700: "#0B5D4B", 100: "#DDEFE9"}),
    "fuente": ramp(fuente_H, 0.13, {300: "#2DD4BF", 400: "#1FB5A1"}),
    "ambar":  ramp(70, 0.15),
    "arcilla":ramp(30, 0.17),
    "cielo":  ramp(255, 0.12),
}
PRIM["tierra"][25] = "#F4F7F6"

T = lambda n, s: PRIM[n][s]
SEM = {
  # role: (light, dark)
  "ground":        (T("tierra",25),  T("tierra",950)),
  "surface":       ("#FFFFFF",       oklch_to_hex(0.235, 0.012, surco_H)),
  "raised":        ("#FFFFFF",       oklch_to_hex(0.28, 0.013, surco_H)),
  "sunken":        (T("tierra",100), oklch_to_hex(0.17, 0.010, surco_H)),
  "border":        (T("tierra",200), oklch_to_hex(0.33, 0.014, surco_H)),
  "border-strong": (T("tierra",500), oklch_to_hex(0.56, 0.018, surco_H)),
  "ink":           (T("tierra",950), T("tierra",25)),
  "ink-muted":     (T("tierra",700), T("tierra",300)),
  # A shade darker than tierra 600 (lighter than 400 in dark) so captions
  # stay at 4.5:1 on the sunken, selection and accent-subtle fills too.
  "ink-subtle":    (oklch_to_hex(0.51, 0.014, surco_H), oklch_to_hex(0.73, 0.014, surco_H)),
  "accent":        (T("surco",700),  T("fuente",300)),
  "accent-hover":  (T("surco",800),  T("fuente",200)),
  "on-accent":     ("#FFFFFF",       T("tierra",950)),
  "accent-subtle": (T("surco",100),  oklch_to_hex(0.30, 0.05, surco_H)),
  "accent-ink":    (T("surco",800),  T("fuente",200)),
  "focus":         (T("fuente",600), T("fuente",300)),
  "selection":     (T("surco",100),  oklch_to_hex(0.34, 0.06, surco_H)),
  # Network states: water flowing = connected.
  "status-connected":    (T("fuente",600), T("fuente",300)),
  "status-connecting":   (T("ambar",500),  T("ambar",400)),
  "status-disconnected": (T("tierra",500), T("tierra",500)),
  "status-relay":        (T("cielo",600),  T("cielo",400)),
  "status-blocked":      (T("arcilla",600),T("arcilla",400)),
  # Feedback.
  "success": (T("fuente",700), T("fuente",200)),
  "warning": (T("ambar",700),  T("ambar",300)),
  "danger":  (T("arcilla",600),T("arcilla",400)),
  "on-danger": ("#FFFFFF", T("tierra",950)),
  "info":    (T("cielo",700),  T("cielo",300)),
  "success-subtle": (T("fuente",50), oklch_to_hex(0.28, 0.045, fuente_H)),
  "warning-subtle": (T("ambar",50),  oklch_to_hex(0.28, 0.05, 70)),
  "danger-subtle":  (T("arcilla",50),oklch_to_hex(0.28, 0.06, 30)),
  "info-subtle":    (T("cielo",50),  oklch_to_hex(0.28, 0.045, 255)),
}

# (foreground, background, minimum): 4.5 text, 3.0 UI indicators / large text.
PAIRS = [
  ("ink","ground",4.5),("ink","surface",4.5),("ink-muted","surface",4.5),("ink-subtle","surface",4.5),
  ("on-accent","accent",4.5),("accent","surface",3.0),("accent-ink","accent-subtle",4.5),
  ("focus","surface",3.0),("ink","selection",4.5),
  ("status-connected","surface",3.0),("status-connecting","surface",3.0),
  ("status-disconnected","surface",3.0),("status-relay","surface",3.0),("status-blocked","surface",3.0),
  ("success","success-subtle",4.5),("warning","warning-subtle",4.5),
  ("danger","danger-subtle",4.5),("info","info-subtle",4.5),("on-danger","danger",4.5),
  ("border-strong","surface",3.0),
  # Captions and secondary text sit on every fill, not only the surface.
  ("ink-subtle","ground",4.5),("ink-subtle","sunken",4.5),("ink-subtle","raised",4.5),
  ("ink-subtle","selection",4.5),("ink-subtle","accent-subtle",4.5),
  ("ink-muted","sunken",4.5),("ink-muted","selection",4.5),("accent-ink","surface",4.5),
  ("on-accent","accent-hover",4.5),("focus","ground",3.0),("focus","sunken",3.0),
  ("border-strong","ground",3.0),
]
report = []
for fg,bg,mn in PAIRS:
    for i,mode in enumerate(("light","dark")):
        r = contrast(SEM[fg][i], SEM[bg][i])
        report.append((mode,fg,bg,round(r,2),mn,"ok" if r>=mn else "FAIL"))

tokens = {"primitive": {n:{str(k):v for k,v in sorted(r.items())} for n,r in PRIM.items()},
          "semantic": {"light":{k:v[0] for k,v in SEM.items()}, "dark":{k:v[1] for k,v in SEM.items()}},
          "contrast": [dict(mode=m,fg=f,bg=b,ratio=r,min=mn,result=res) for m,f,b,r,mn,res in report]}
json.dump(tokens, open("tokens.json","w"), indent=2)

for row in report:
    if row[5] != "ok" or "--all" in __import__("sys").argv: print(*row)
print("fails:", sum(1 for r in report if r[5]!="ok"), "of", len(report))

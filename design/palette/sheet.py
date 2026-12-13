# Renders palette.svg: primitive ramps plus the semantic roles applied to a
# small client screen in light and dark.
import json
t = json.load(open("tokens.json"))
P, S = t["primitive"], t["semantic"]
W = 1400
out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} 1260" font-family="Inter, sans-serif">',
       f'<rect width="{W}" height="1260" fill="#FFFFFF"/>',
       '<text x="48" y="64" font-size="30" font-weight="700" fill="#0F1F1B">acequia · paleta</text>',
       '<text x="48" y="94" font-size="15" fill="#4E5854">Primitivas OKLCH ancladas en el logo (Surco #0B5D4B, Fuente #1FB5A1, Tinta #0F1F1B). Los componentes solo leen roles semánticos.</text>']
y = 130
for name, ramp in P.items():
    out.append(f'<text x="48" y="{y+30}" font-size="15" font-weight="600" fill="#0F1F1B">{name}</text>')
    keys = sorted(ramp, key=int)
    for i, k in enumerate(keys):
        x = 160 + i * 98
        out.append(f'<rect x="{x}" y="{y}" width="92" height="44" rx="6" fill="{ramp[k]}" stroke="#D5DBD8"/>')
        out.append(f'<text x="{x}" y="{y+60}" font-size="11" fill="#4E5854">{k} {ramp[k]}</text>')
    y += 80

def screen(x0, y0, mode, title):
    c = S[mode]
    o = [f'<text x="{x0}" y="{y0-14}" font-size="16" font-weight="700" fill="#0F1F1B">{title}</text>',
         f'<rect x="{x0}" y="{y0}" width="620" height="580" rx="14" fill="{c["ground"]}" stroke="#D5DBD8"/>']
    # status card
    o.append(f'<rect x="{x0+24}" y="{y0+24}" width="572" height="120" rx="10" fill="{c["surface"]}" stroke="{c["border"]}"/>')
    o.append(f'<circle cx="{x0+56}" cy="{y0+64}" r="9" fill="{c["status-connected"]}"/>')
    o.append(f'<text x="{x0+76}" y="{y0+70}" font-size="18" font-weight="700" fill="{c["ink"]}">Conectado a acme.example</text>')
    o.append(f'<text x="{x0+76}" y="{y0+96}" font-size="14" fill="{c["ink-muted"]}">fd7a:3c1e:9b20::4f12 · 12 peers visibles</text>')
    o.append(f'<rect x="{x0+456}" y="{y0+84}" width="120" height="40" rx="8" fill="{c["accent"]}"/>')
    o.append(f'<text x="{x0+516}" y="{y0+109}" font-size="14" font-weight="600" text-anchor="middle" fill="{c["on-accent"]}">Desconectar</text>')
    # peer list
    rows = [("laptop-sergio","directo · 3 ms","status-connected"),
            ("build-01","relay sa-east · 41 ms","status-relay"),
            ("nas-casa","conectando…","status-connecting"),
            ("tv-living","desconectado","status-disconnected"),
            ("printer-3f","bloqueado por policy","status-blocked")]
    o.append(f'<rect x="{x0+24}" y="{y0+164}" width="572" height="{len(rows)*52}" rx="10" fill="{c["surface"]}" stroke="{c["border"]}"/>')
    for i,(n,d,st) in enumerate(rows):
        ry = y0+164+i*52
        if i == 1:
            o.append(f'<rect x="{x0+25}" y="{ry+1}" width="570" height="50" fill="{c["selection"]}"/>')
        if i: o.append(f'<line x1="{x0+24}" x2="{x0+596}" y1="{ry}" y2="{ry}" stroke="{c["border"]}"/>')
        o.append(f'<circle cx="{x0+52}" cy="{ry+26}" r="6" fill="{c[st]}"/>')
        o.append(f'<text x="{x0+70}" y="{ry+31}" font-size="15" font-weight="600" fill="{c["ink"]}">{n}</text>')
        o.append(f'<text x="{x0+580}" y="{ry+31}" font-size="13" text-anchor="end" fill="{c["ink-subtle"]}">{d}</text>')
    # banners
    by = y0+164+len(rows)*52+20
    for i,(k,txt) in enumerate([("danger","DNS: 3 dominios bloqueados en la última hora"),("info","Hay una versión nueva del servicio")]):
        yy = by + i*50
        o.append(f'<rect x="{x0+24}" y="{yy}" width="572" height="40" rx="8" fill="{c[k+"-subtle"]}"/>')
        o.append(f'<text x="{x0+40}" y="{yy+25}" font-size="14" font-weight="600" fill="{c[k]}">{txt}</text>')
    # focus ring + input
    fy = by + 104
    return o

out += screen(48, 640, "light", "Tema claro")
out += screen(732, 640, "dark", "Tema oscuro")
out.append('</svg>')
open("palette.svg","w").write("\n".join(out))

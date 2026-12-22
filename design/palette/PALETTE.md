# acequia · paleta de la app

Propuesta de color para la app (Freya en desktop: ventana, tray y consola de
admin; istmo en Android/iOS). Deriva de la paleta del logo
(`design/logo/GUIDELINES.md`). Fuente de verdad: `tokens.json`, generado por
`palette.py`; `palette.png` muestra las rampas y los roles aplicados.

## Escena y estrategia

Se usa de dos maneras: de reojo (tray, notificación, pantalla de estado en el
teléfono) y en sesiones de admin largas (grupos, policy, dispositivos). Sigue
el tema del sistema; claro y oscuro son variantes de primera clase, no una
inversión.

Estrategia **restrained**: neutrales teñidos hacia el verde de la marca
(`tierra`) y un solo acento (`surco` en claro, `fuente` en oscuro) en menos
del 10% de la superficie. El color fuerte queda para lo que importa: el estado
de la red. Metáfora que ordena los estados: **el agua corre = conectado**.

## Primitivas

Rampas OKLCH de 11 pasos (50–950) con el croma máximo a media rampa:

| Rampa | Rol | Anclas del logo |
|---|---|---|
| `tierra` | Neutrales teñidos de verde | 25 `#F4F7F6` (Papel), 950 `#0F1F1B` (Tinta) |
| `surco` | Marca, acento en claro | 700 `#0B5D4B`, 100 `#DDEFE9` |
| `fuente` | Agua: acento en oscuro, conectado, éxito | 300 `#2DD4BF`, 400 `#1FB5A1` |
| `ambar` | Conectando, advertencia | — |
| `arcilla` | Bloqueado, error, destructivo | — |
| `cielo` | Relay, información | — |

## Roles semánticos

Los componentes leen solo esta capa. Contraste WCAG: claro / oscuro; mínimo
4.5:1 para texto y 3:1 para indicadores, bordes de control y foco. Los 40
pares verificados pasan.

| Rol | Claro | Oscuro | Contraste | Uso |
|---|---|---|---|---|
| `ground` | `#F4F7F6` | `#0F1F1B` | — | Fondo de ventana |
| `surface` | `#FFFFFF` | `#18201D` | — | Tarjetas, listas, paneles |
| `raised` | `#FFFFFF` | `#232B28` | — | Popovers, menús, diálogos |
| `sunken` | `#EAEEEC` | `#0B110F` | — | Inputs, áreas hundidas |
| `border` | `#D5DBD8` | `#2E3835` | — | Divisores |
| `border-strong` | `#7E8985` | `#6A7873` | 3.62 / 3.6 sobre surface | Bordes de inputs y controles |
| `ink` | `#0F1F1B` | `#F4F7F6` | 17.04 / 15.42 sobre surface | Texto principal |
| `ink-muted` | `#4E5854` | `#B7C0BD` | 7.37 / 8.94 sobre surface | Texto secundario |
| `ink-subtle` | `#5E6965` | `#9FABA7` | 5.70 / 7.01 sobre surface, 4.5 o más sobre sunken, selection y accent-subtle | Metadatos, timestamps |
| `accent` | `#0B5D4B` | `#2DD4BF` | 7.83 / 8.93 sobre surface | Acción primaria, selección activa |
| `accent-hover` | `#074B3C` | `#AAE8DB` | — | Hover/pressed de acción primaria |
| `on-accent` | `#FFFFFF` | `#0F1F1B` | 7.83 / 9.16 sobre accent | Texto sobre accent |
| `accent-subtle` | `#DDEFE9` | `#0B362B` | — | Fondo de chips y pestaña activa |
| `accent-ink` | `#074B3C` | `#AAE8DB` | 8.46 / 9.69 sobre accent-subtle | Texto sobre accent-subtle |
| `focus` | `#007D6F` | `#2DD4BF` | 5.04 / 8.93 sobre surface | Anillo de foco |
| `selection` | `#DDEFE9` | `#0A4235` | 14.28 / 10.57 (ink sobre ella) | Fila seleccionada |
| `status-connected` | `#007D6F` | `#2DD4BF` | 5.04 / 8.93 sobre surface | Conectado / ruta directa |
| `status-relay` | `#376DAF` | `#71A4E5` | 5.29 / 6.45 sobre surface | Conectado por relay |
| `status-connecting` | `#B77614` | `#D8902D` | 3.74 / 6.29 sobre surface | Conectando / degradado |
| `status-disconnected` | `#7E8985` | `#7E8985` | 3.62 / 4.59 sobre surface | Sin conexión |
| `status-blocked` | `#BA3728` | `#F37765` | 5.73 / 6.05 sobre surface | Bloqueado por policy o DNS |
| `success` | `#076358` | `#AAE8DB` | 6.7 / 10.42 sobre success-subtle | Texto de éxito |
| `warning` | `#774A02` | `#ECB16A` | 7.05 / 7.77 sobre warning-subtle | Texto de advertencia |
| `danger` | `#BA3728` | `#F37765` | 5.31 / 5.42 sobre danger-subtle | Error, acción destructiva |
| `on-danger` | `#FFFFFF` | `#0F1F1B` | 5.73 / 6.2 sobre danger | Texto sobre danger |
| `info` | `#255691` | `#97C1F7` | 6.93 / 7.81 sobre info-subtle | Información |

Fondos suaves de feedback (`success-subtle`, `warning-subtle`,
`danger-subtle`, `info-subtle`) están en `tokens.json`.

## Reglas

- **El estado nunca va solo en color.** Cada estado de red lleva forma o
  texto además del color (punto lleno, anillo, ícono de relay, candado,
  etiqueta), para daltonismo y para el tray a una tinta.
- **Conectado y relay son ambos "bien".** Relay no es advertencia: se marca
  con `cielo` para informar la ruta (más latencia), no para alarmar.
- **Bloqueado ≠ error.** `status-blocked` marca una decisión de la policy o
  del DNS; `danger` es una falla o una acción destructiva. Comparten matiz
  (`arcilla`) pero no iconografía.
- **El acento no es estado.** El botón primario usa `accent`; un dispositivo
  conectado usa `status-connected`. En claro se parecen (familia verde), así
  que el estado siempre lleva su forma.
- **Tray:** íconos a una tinta del sistema (plantilla en macOS, monocromo en
  Linux/Windows) con la forma marcando el estado; el color de estado solo
  como punto superpuesto donde el sistema lo permita.
- **Mobile:** los controles nativos conservan los colores del sistema; la
  marca entra por el acento, el estado de red y los íconos.
- Ningún componente usa hex literales ni primitivas: si falta un rol, se
  agrega aquí y en `palette.py`.

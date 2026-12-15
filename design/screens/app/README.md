# App screenshots

Rendered from the real interface by `tests/screens.rs` (freya-testing,
headless, Inter Display, 2x like the Penpot exports) on the mock backend.
Each file is named after the Penpot board it reproduces; the board lives in
the **acequia** file (see `design/UX.md`).

```bash
SCREENSHOT_DIR=design/screens/app nix develop -c cargo test --test screens
```

| File | Penpot page | Board |
|---|---|---|
| `M01-red-conectado.png` | 03 - Tray - Miembro | M01 Red - conectado |
| `M02-red-conectando.png` | 03 | M02 Red - conectando |
| `M03-red-desconectado.png` | 03 | M03 Red - desconectado |
| `M04-red-coordinador-inaccesible.png` | 03 | M04 Red - coordinador inaccesible |
| `M05-red-servicio-caido.png` | 03 | M05 Red - servicio caído |
| `M06-red-sesion-expirada.png` | 03 | M06 Red - sesión expirada |
| `M07-red-sin-dispositivos.png` | 03 | M07 Red - sin dispositivos |
| `M08-red-busqueda-sin-resultados.png` | 03 | M08 Red - búsqueda sin resultados |
| `M09-red-con-exit-node.png` | 03 | M09 Red - con exit node |
| `M10-dispositivo-directo.png` | 03 | M10 Dispositivo - directo |
| `M11-dispositivo-relay.png` | 03 | M11 Dispositivo - por relay |
| `M12-dispositivo-bloqueado.png` | 03 | M12 Dispositivo - bloqueado |
| `M13-exit-node.png` | 03 | M13 Exit node |
| `M14-dns-activo.png` | 03 | M14 DNS - activo |
| `M15-dns-sin-bloqueos.png` | 03 | M15 DNS - sin bloqueos |
| `M16-dns-exigido.png` | 03 | M16 DNS - exigido por la organización |
| `M17-ajustes.png` | 03 | M17 Ajustes |
| `M18-cuenta-invitado.png` | 03 | M18 Cuenta - invitado |
| `M19-mis-dispositivos.png` | 03 | M19 Mis dispositivos |
| `M20-redes.png` | 03 | M20 Redes |
| `M21-diagnostico.png` | 03 | M21 Diagnóstico |
| `M22-confirmar-exit-node.png` | 03 | M22 Confirmar exit node |
| `M23-toast-direccion-copiada.png` | 03 | M23 Toast - dirección copiada |
| `O1-bienvenida.png` to `O7-servicio-no-instalado.png` | 03 | O1 to O7 onboarding |
| `A01-red-admin.png` | 04 - Tray - Admin | A01 Red - admin |
| `A02-admin-inicio.png` | 04 | A02 Admin - inicio |
| `A03-aprobaciones.png`, `A04-aprobaciones-vacio.png` | 04 | A03, A04 Aprobaciones |
| `A05-invitaciones.png`, `A06-nueva-invitacion.png`, `A07-invitacion-creada.png` | 04 | A05 to A07 Invitaciones |
| `A08-usuarios.png`, `A09-usuario.png`, `A10-usuario-invitado.png`, `A23-eliminar-usuario.png` | 04 | A08 to A10, A23 Usuarios |
| `A11-grupos.png`, `A12-grupo.png` | 04 | A11, A12 Grupos |
| `A17-filtro-dns-admin.png` | 04 | A17 Filtro DNS - admin |
| `A18-infraestructura.png` | 04 | A18 Infraestructura |
| `A19-identidad.png`, `A20-proveedor-oidc.png` | 04 | A19, A20 Identidad |
| `A21-federacion.png`, `A22-nueva-federacion.png` | 04 | A21, A22 Federación |
| `A24-dispositivo-bloqueado-admin.png` | 04 | A24 Dispositivo bloqueado - admin |
| `P01-reglas-lista.png` to `P30-regla-avanzada.png` | 07 Admin - Reglas de acceso | P01 to P30 (A13 to A16 were removed; P01, P03, P09 and P17 replace them) |
| `Mo01-red-conectado.png` to `Mo06-bienvenida.png` | 05 - Mobile | Mo01 to Mo06 |
| `MP01-*.png`, `MP05-*.png`, `MP12-*.png`, `MP14-*.png`, `MP28-*.png` | 07 | MP01, MP05, MP12, MP14, MP28 |
| `D01-red-conectado.png` to `D10-mobile-red-conectado.png` | 06 - Oscuro | D01 to D10 |

Phone screenshots leave the status bar and home indicator areas empty: the
OS draws them (the boards show a mock of them).

The Penpot file was revised on 2026-12-15 (no decorative glyphs in text,
PeerRow latency column, Connection card with the address on its own line,
pickers, A06, A07 and Mo05 rebuilt for invite links and QR, new page 08).
Screenshots taken before that date show the previous boards; regenerate them
after the app follows the revision.

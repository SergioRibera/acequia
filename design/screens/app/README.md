# App screenshots

Rendered from the real interface by `tests/screens.rs` (freya-testing,
headless, Inter Display, 2x like the Penpot exports) on the mock backend.
The images are not in the repository: the command below writes them here, where
Git ignores them. Each file is named after the Penpot board it reproduces; the board lives in
the **acequia** file (see `design/UX.md`).

```bash
SCREENSHOT_DIR=design/screens/app nix develop -c cargo test --test screens --test components
```

Every board also checks that no rendered text holds a decorative
character (`tests/common` `decorative`); `TEXTS_DIR=<dir>` writes the texts
of each board next to it, to compare with the Penpot file.

| File | Penpot page | Board |
|---|---|---|
| `M01-red-conectado.png` | 03 - Tray - Miembro | M01 Red - conectado |
| `M02-red-conectando.png` | 03 | M02 Red - conectando |
| `M03-red-desconectado.png` | 03 | M03 Red - desconectado |
| `M04-red-coordinador-inaccesible.png` | 03 | M04 Red - coordinador inaccesible |
| `M05-red-servicio-caido.png` | 03 | M05 Red - servicio caído |
| `M06-red-dado-de-baja.png` | 03 (as "sesión expirada") | M06 Red - the device was removed from the network |
| `M06b-*.png` to `M06g-*.png` | not drawn | M06 for a device not approved, unknown or re-keyed, another server's key, an incompatible version, any other end |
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
| `DH01-dns-historial.png` | not in the file | DNS tab with what the filter blocked on this device (kept on the device only) |
| `DH02-dns-lo-bloqueado.png` | not in the file | Lo bloqueado: every name kept, with search |
| `DH03-dns-borrar-historial.png` | not in the file | Borrar historial, confirmation |
| `DH04-dns-sin-guardar.png` | not in the file | Guardar lo bloqueado off |
| `DH05-*.png` to `DH09-*.png` | not in the file | phone and dark copies of DH01 and DH02 |
| `V01-acceso-por-vencer.png` | not in the file | Red, days before this device has to sign in again |
| `V02-acceso-vencido.png` | not in the file | Red, access expired |
| `V03-acceso-vencido-sin-proveedor.png` | not in the file | Red, access expired and an admin renews it |
| `V04-iniciar-sesion-de-nuevo.png` | not in the file | Iniciar sesión de nuevo |
| `V05-cada-cuanto.png` | not in the file | Volver a iniciar sesión, the owners' setting |
| `V0*-mobile.png`, `V0*-oscuro.png` | not in the file | phone and dark copies |
| `V06-vencidos-y-por-vencer-oscuro.png` | not in the file | the same screen, scrolled to the devices due |
| `Q01-analitica-resumen.png` | 12 (not drawn yet) | Q01 Analítica - resumen; `Q01b` desactivada, `Q01c` sin datos |
| `Q02-analitica-dns.png` | 12 (not drawn yet) | Q02 DNS: consultas y bloqueadas, día por hora, por lista, por grupo |
| `Q03-analitica-dominios.png` | 12 (not drawn yet) | Q03 Dominios bloqueados (al menos k_domain personas) |
| `Q04-analitica-filtros.png` | 12 (not drawn yet) | Q04 Filtros y listas: versiones fijadas por grupo |
| `Q13-analitica-ajustes.png` | 12 (not drawn yet) | Q13 Ajustes de analítica (owners) |
| `Q14-analitica-exportar.png` | 12 (not drawn yet) | Q14 Exportar: CSV diario y receta de la API |
| `Q21-dns-lo-que-se-recoge.png` | 12 (not drawn yet) | Q21 DNS tab card (scrolled out of view; see the flows) |
| `Q22-lo-que-se-envia.png` | 12 (not drawn yet) | Q22 Lo que se envía |
| `Q24-privacidad-de-la-red.png` | 12 (not drawn yet) | Q24 Privacidad de la red; `Q24b` nada se recoge |
| `MQ*`, `DQ*` | 12 (not drawn yet) | phone and dark copies |
| `M17-ajustes.png` | 03 | M17 Ajustes |
| `M18-cuenta-invitado.png` | 03 | M18 Cuenta - invitado |
| `M19-mis-dispositivos.png` | 03 | M19 Mis dispositivos |
| `M21-diagnostico.png` | 03 | M21 Diagnóstico |
| `M21b-compartir-diagnostico.png` | 03 | M21b Compartir diagnóstico (not in the Penpot file) |
| `M22-confirmar-exit-node.png` | 03 | M22 Confirmar exit node |
| `M23-toast-direccion-copiada.png` | 03 | M23 Toast - dirección copiada |
| `O1-bienvenida.png` to `O7-servicio-no-instalado.png` | 03 | O1 to O7 onboarding |
| `C01-checkbox.png` | 01 - Componentes | Checkbox: off, on, mixed by default, hover, focus, pressed, disabled, error; light left, dark right |
| `C02-radio.png` | 01 | Radio: off, on by the same states |
| `C03-picker-row.png` | 01 | PickerRow: multi off, on, indeterminate, locked; single off, on; person and guest badges |
| `C04-picker-field.png` | 01 | PickerField: empty, filled, error, disabled, read-only, loading |
| `C05-select-card.png` | 01 | SelectCard: off, on, disabled off, disabled on |
| `C06-invite-link.png` | 01 | InviteLink: default, expired (hover, pressed, focus and copied come from interaction; copied is on `Mo05`) |
| `C07-qr-code.png` | 01 | QRCode: default, loading, expired, used, revoked |
| `C08-detail-row.png` | 01 | DetailRow: text, copy, badge, link, and the empty value "Sin asignar" |
| `C09-keycap-chip-switch.png` | 01 | Keycap (Ctrl, D), Chip input, input error and chosen, Switch on, off, loading on and off, disabled |
| `C10-toast.png` | 01 | Toast: success, success-undo, info, warning, loading, error |
| `C11-secret-field-status-list-row.png` | 01 Componentes | SecretField revealed, reveal, reveal waiting and masked; StatusCode tiles (201, 403, 503, ERR); the `plug` and `webhook` icons; the ListRow of page 10 |
| `A01-red-admin.png` | 04 - Tray - Admin | A01 Red - admin |
| `A02-admin-inicio.png` | 04 | A02 Admin - inicio |
| `A02-ajustes-de-la-organizacion.png` | none | Organization settings from A02 (no board; built with the kit) |
| `A03-aprobaciones.png`, `A04-aprobaciones-vacio.png` | 04 | A03, A04 Aprobaciones |
| `A05-invitaciones.png`, `A06-nueva-invitacion.png`, `A07-invitacion-creada.png` | 04 | A05 to A07 Invitaciones (A06 with two groups chosen, A07 with the link, its QR code and the details) |
| `A05-invitaciones-revocada.png` | none | A05 after revoking an invitation from A07 (no board) |
| `A08-usuarios.png`, `A09-usuario.png`, `A10-usuario-invitado.png`, `A23-eliminar-usuario.png` | 04 | A08 to A10, A23 Usuarios |
| `A09-dispositivo-de-una-persona.png` | none | A device of a person from A09: rename and revoke (no board) |
| `A11-grupos.png`, `A12-grupo.png` | 04 | A11, A12 Grupos |
| `A11-nuevo-grupo.png` | none | A11 "+ Nuevo grupo" dialog (no board) |
| `A17-filtro-dns-admin.png` | 04 | A17 Filtro DNS - admin |
| `A18-infraestructura.png` | 04 | A18 Infraestructura |
| `A19-identidad.png`, `A20-proveedor-oidc.png` | 04 | A19, A20 Identidad |
| `A21-federacion.png`, `A22-nueva-federacion.png` | 04 | A21, A22 Federación |
| `A24-dispositivo-bloqueado-admin.png` | 04 | A24 Dispositivo bloqueado - admin |
| `P01-reglas-lista.png` to `P30-regla-avanzada.png` | 07 Admin - Reglas de acceso | P01 to P30 (A13 to A16 were removed; P01, P03, P09 and P17 replace them) |
| `Mo01-red-conectado.png` to `Mo06-bienvenida.png` | 05 - Mobile | Mo01 to Mo06 |
| `MP01-*.png`, `MP05-*.png`, `MP12-*.png`, `MP14-*.png`, `MP28-*.png` | 07 | MP01, MP05, MP12, MP14, MP28 |
| `D01-red-conectado.png` to `D10-mobile-red-conectado.png`, `D11-unirse-confirmar-red.png` | 06 - Oscuro | D01 to D11 |
| `J01-unirse-confirmar-red.png` to `J06-pegar-codigo-incompleto.png` | 08 Invitaciones - enlace y QR | J01 to J06 joining from a link (J03 waiting on the coordinator) |
| `E01-invitacion-vencida.png` to `E08-version-de-enlace-nueva.png` | 08 | E01 to E08, one per `JoinProblem` |
| `I01-para-quien-persona-nueva.png`, `I02-para-quien-alguien-de-la-red.png`, `I03-grupos-de-la-invitacion.png` | 08 | I01 to I03 invite pickers |
| `MJ01-*.png`, `MJ03-*.png`, `MJ04-*.png`, `MJ05-*.png` | 08 | MJ01, MJ03 to MJ05 (MJ02 is the system scanner istmo opens, not drawn by the app) |
| `N01-red-selector-de-red-en-el-encabezado.png` | 09 Redes - cambio rapido | N01 Red - selector de red en el encabezado |
| `N02-selector-de-redes-abierto.png` | 09 | N02 Selector de redes abierto |
| `N03-cambiando-de-red.png` | 09 | N03 Cambiando de red (held at "Verificando") |
| `N04-cambio-listo-deshacer.png` | 09 | N04 Cambio listo - deshacer |
| `N05-cambiar-con-exit-node-y-bloqueo-sin-vpn.png` | 09 | N05 Cambiar con exit node y bloqueo sin VPN |
| `N06-red-elegida-sin-contacto.png` | 09 | N06 Red elegida sin contacto |
| `N07-selector-todos-los-estados.png` | 09 | N07 Selector - todos los estados |
| `N08-red-guardada-detalle.png` | 09 | N08 Red guardada - detalle |
| `N09-renombrar-red.png` | 09 | N09 Renombrar red |
| `N10-quitar-red-confirmar.png` | 09 | N10 Quitar red - confirmar |
| `N11-agregar-red-elegir-como.png` | 09 | N11 Agregar red - elegir cómo |
| `N12-pendiente-en-una-red-no-activa.png` | 09 | N12 Pendiente en una red no activa |
| `N13-red-que-pide-iniciar-sesion.png` | 09 | N13 Red que pide iniciar sesión |
| `N14-red-dada-de-baja.png` | 09 | N14 Red dada de baja |
| `N15-unirse-listo-red-activa-nueva.png`, `N16-unirse-listo-sin-cambiar.png` | 09 | N15, N16 end of joining another network |
| `N17-admin-sigue-a-la-red-activa.png` | 09 | N17 Admin sigue a la red activa |
| `N18-una-sola-red-selector.png` | 09 | N18 Una sola red - selector |
| `N19-ajustes-redes.png` | 09 | N19 Ajustes - Redes (replaces M20 Redes of page 03) |
| `N20-limite-de-redes-guardadas.png` | 09 | N20 Límite de redes guardadas |
| `MN01-*.png` to `MN08-*.png` | 09 | MN01 to MN08 mobile (MN02 the bottom sheet) |
| `DN01-*.png` to `DN07-*.png` | 09 | DN01 to DN07 dark |
| `AP01-*.png` to `AP06-*.png` | 11 Android - Segundo plano y permisos | AP01 to AP06 permission flow (design/android-background.md; drawn on Penpot page 11) |
| `AS01-*.png` to `AS04-*.png` | 11 | AS01 to AS04 Ajustes, Segundo plano (AS03 the bottom sheet) |
| `AH01-*.png`, `AH02-*.png` | 11 | AH01 home banner, AH02 after the fix (success snackbar) |
| `AD-*.png` | 11 | dark copies of AP01 to AP06, AS02, AS03 and AH01 |
| `G01-admin-inicio-con-integraciones.png` | 10 Admin - Integraciones | G01 Admin home with the Integraciones row (scrolled) |
| `G02-*.png`, `G04-*.png` to `G06-*.png` | 10 | G02 hub (owner), G04 setting on with the undo snackbar, G05 people admin with tokens, G06 network admin read only |
| `K01-*.png` to `K22-*.png` | 10 | Tokens: K01 empty, K02 list, K03 form, K04 role, K05 scopes, K06 shown once, K07 copied, K08 detail and activity, K09 revoke, K10 expired, K11 revoked, K12 waiting (author), K14 errors, K15 approved (one view), K16 and K17 never expires, K18 list with a token without expiry, K19 its detail, K20 form as people admin, K21 their scope picker, K22 read only |
| `W01-*.png` to `W14-*.png` | 10 | Webhooks: W01 empty, W02 list, W03 form, W04 events, W05 secret once, W06 detail, W07 deliveries, W08 delivery, W09 test delivered, W10 test failed, W11 paused for failures, W12 delete, W13 errors, W14 read only |
| `MI01-*.png` to `MI10-*.png` | 10 | MI01 hub, MI02 token list, MI03 new token, MI04 token shown, MI05 revoke, MI06 deliveries, MI10 never expires (phone) |
| `DI01-*.png` to `DI10-*.png` | 10 | DI01 hub, DI02 token shown, DI03 deliveries, DI05 new token, DI06 revoke, DI08 phone token list, DI10 never expires acknowledged (dark) |
| `S01-estado-conexion-apagada*.png` | 12 - Estados | S01 a screen that cannot load while the connection is off: "Conectar" turns it on (tray, `-oscuro`, `-mobile`, `-mobile-oscuro`) |
| `S02-estado-reconectando*.png` | 12 | S02 connected, the coordinator does not answer: "Probar ahora", "Ver diagnóstico" |
| `S03-estado-servicio-no-responde*.png`, `S03b-estado-servicio-como-iniciarlo.png` | 12 | S03 the desktop service does not answer ("Reintentando en 5 s"); S03b with "Cómo iniciarlo" open. On a phone (`-mobile`) the same cause is the connection off |
| `S04-estado-tiempo-agotado*.png` | 12 | S04 no answer in time: "Reintentar" |
| `S05-estado-no-disponible*.png` | 12 | S05 not offered by this version: neutral, no action |
| `S06-estado-sin-red-activa*.png` | 12 | S06 networks saved, none active: "Elegir una red" opens the switcher |
| `S07-estado-no-se-pudo-cargar*.png`, `S07b-estado-detalles.png` | 12 | S07 any other failure: "Reintentar" and "Detalles" (S07b open) |
| `S08-estado-dado-de-baja*.png` | not drawn | S08: the network ended this device's session; "Ver la red" (tray, `-oscuro`, `-mobile`, `-mobile-oscuro`) |
| `AC01-*.png` to `AC05-*.png` | not in the Penpot file | Actualizaciones: AC01 up to date, AC02 a newer version an administrator installs, AC03 one the organization requires (desktop, installs itself; phone, by hand), AC04 installing, AC05 a failed install |
| `AC06-red-version-requerida.png`, `AC07-ajustes-version-nueva.png` | not in the Penpot file | the Red tab's banner for a required version, and the row in Ajustes |
| `text-200/state-*.png` | 12 | S01 and S07b at 200 % text, phone and tray |

Phone screenshots leave the status bar and home indicator areas empty: the
OS draws them (the boards show a mock of them).

The screenshots follow the revision of 2026-12-15 (no decorative glyphs,
PeerRow latency column, Connection card with the address on its own line,
pickers, A06, A07 and Mo05 rebuilt for invite links and QR, page 08).
Known differences with the boards, all from data rather than layout:

- Fingerprints and selectors come from the mock's demo link
  (`0202 0202 0202 0202`, `aq-aeaqcaib`); the boards print sample values.
- E01 and E02 leave out the expiry date and the use count: the coordinator
  refuses an expired or used-up invite without them.
- J02 has no approval notice: whether an invite needs approval is not in
  the link and the coordinator registers invited devices directly.
- J03 shows the first step running until the coordinator answers: the
  registration is one call, so the steps before it cannot be told apart.
- I03 has no locked "admins" row: the mock has no owner-only group (the
  locked state is on `C03`).
- Lists show the mock's peers, users and groups; the boards crop them.
- Page 07 boards (P, MP) keep the texts of the access-rules design where
  the mock data differs (people, ports and dates of the samples).
- Page 09: every root header is the `NetworkSwitcher` plus the avatar
  (the logo is gone, as on the boards), so M, A, D and Mo boards were
  rendered again. N12 shows Estudio (the mock's pending network) where the
  board shows Cliente; N05 names the exit node but not the target's own
  exit node choice, which the service does not report; N20 is reached from
  an invite link and keeps it in memory, removing a network reads the link
  again (E05 asks again before J01 while another network is active).
- Page 10: the S boards (SCIM) and MI07 to MI09, DI04, DI07 and DI09 are
  not rendered: the coordinator has no SCIM yet, so the app leaves it out.
  K13 (approving a token) is the request screen of page 07, which shows a
  token request as a card named by its summary. G02 has no list of recent
  integration activity: the admin API reads activity per token only.
  Penpot was not reachable when these were built; layouts follow
  design/integrations.md and page 01.
- Page 12 (Analítica): Penpot was not reachable, so the Q boards are the
  reference until the page is drawn. Charts are boxes only (columns,
  stacked columns, ranked bars, heatmap, bands); time series are columns
  rather than lines, so every chart renders the same in every window.

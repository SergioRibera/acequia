## Analítica de la organización (docs/analytics.md): Q01 a Q04, Q13, Q14
## para quien administra, Q20 a Q24 para los miembros.

analytics-title = Analítica
analytics-dns = DNS
analytics-blocked-domains = Dominios bloqueados
analytics-filters = Filtros y listas
analytics-export = Exportar
analytics-settings = Ajustes de analítica
analytics-privacy = Privacidad de la red
analytics-organization = Toda la organización
analytics-other = Otros
analytics-yes = Sí
analytics-no = No
analytics-days = { $days ->
    [one] 1 día
   *[other] { $days } días
}
analytics-date-hour = { $date } a las { $time } UTC

analytics-level-off = Desactivado
analytics-level-counts = Recuentos
analytics-level-domains = Recuentos y dominios bloqueados
analytics-level-off-short = No
analytics-level-counts-short = Recuentos
analytics-level-domains-short = Y dominios
analytics-level-off-hint = Los dispositivos no envían nada.
analytics-level-counts-hint = Cada hora: cuántas consultas hubo y cuántas bloqueó cada lista. Sin nombres de dominios.
analytics-level-domains-hint = Además, los dominios que bloquearon las listas, solo si los bloquearon suficientes personas. Empieza un día después de avisar a los miembros.

analytics-coverage = { $reporting } de { $expected } dispositivos informaron; { $dropped ->
    [0] no falta ninguna hora
    [one] falta 1 hora
   *[other] faltan { $dropped } horas
}
analytics-range-day = 24 h
analytics-range-week = 7 días
analytics-range-month = 30 días
analytics-range-quarter = 90 días
analytics-axis-max = Máximo { $max }
analytics-see-table = Ver como tabla
analytics-see-chart = Ver como gráfico
analytics-allowed = Permitidas

analytics-blocked-today = Bloqueadas hoy
analytics-share-blocked = Filtrado hoy
analytics-reads-audited = Cada lectura queda en el registro de auditoría. Leído { $reads ->
    [one] 1 vez
   *[other] { $reads } veces
} en los últimos 30 días.
analytics-off-title = La analítica está desactivada
analytics-off-body-owner = Elige qué recoge la organización y para qué. Los miembros lo verán antes de que empiece.
analytics-off-body-other = Pídelo a quien sea propietario de la organización.
analytics-turn-on = Activar
analytics-no-data-title = Aún no hay datos
analytics-no-data-body = Los dispositivos informan cada hora.
analytics-starts-body = Los miembros se enteran antes de que se recoja nada. A partir de entonces, los dispositivos informan cada hora.
analytics-few-title = Faltan personas para mostrar esto
analytics-few-body = Hay datos, pero de menos de { $k } personas. Un propietario puede bajar el mínimo en Ajustes de analítica.
analytics-no-devices-title = Ningún dispositivo informó en este rango
analytics-no-devices-body = Prueba con un rango más largo.

analytics-queries-and-blocked = Consultas y bloqueadas
analytics-blocked-by-list = Bloqueadas por lista
analytics-lists-by-blocks = Listas por bloqueos
analytics-blocked-by-group = Bloqueadas por grupo
analytics-groups-too-small = Ningún grupo llega a { $k } personas en este rango.
analytics-suppressed = { $cells ->
    [one] 1 grupo con menos de { $k } personas
   *[other] { $cells } grupos con menos de { $k } personas
} van en Otros o no se muestran.
analytics-heatmap = Bloqueos por día y hora
analytics-heatmap-hint = Horas en UTC. Más oscuro, más bloqueos.
analytics-mon = lun.
analytics-tue = mar.
analytics-wed = mié.
analytics-thu = jue.
analytics-fri = vie.
analytics-sat = sáb.
analytics-sun = dom.
analytics-overrides = Dominios permitidos que evitaron un bloqueo
analytics-col-allowed-domain = Dominio permitido
analytics-col-hits = Veces
analytics-col-time = Hora
analytics-col-queries = Consultas
analytics-col-blocked = Bloqueadas
analytics-col-forwarded = Reenviadas
analytics-col-domain = Dominio
analytics-col-people = Personas

analytics-domains-banner-title = Solo se muestran dominios bloqueados por al menos { $k } personas
analytics-domains-banner-body = Los demás quedan en Otros. Nunca se recogen los dominios que no se bloquearon.
analytics-top-domains = Dominios más bloqueados, 30 días
analytics-no-domains-title = Aún no hay dominios para mostrar
analytics-no-domains-body = Un dominio aparece cuando lo bloquearon al menos { $k } personas.

analytics-list-versions = Versiones de las listas por grupo, 30 días
analytics-list-versions-hint = Del { $from } al { $to }: cada banda es una versión de una lista mientras estuvo fijada.
analytics-no-pins-title = Ningún grupo tiene listas fijadas
analytics-no-pins-body = Asigna un perfil DNS a un grupo para filtrar sus consultas.

analytics-per-device = Datos por dispositivo
analytics-retention = Conservar
analytics-retention-hint = Días, de 7 a 400. Los datos por dispositivo y los dominios, como mucho 90.
analytics-k = Personas mínimas por dato
analytics-k-hint = De 1 a 50. Un grupo, una lista o un dominio con menos personas no se muestra; los totales de la organización, siempre.
analytics-few-warning-title = Las cifras señalarán a una persona
analytics-few-warning-body = Con un mínimo menor que 3, quien lea la analítica puede saber qué hace una persona. Se avisa a los miembros. Pensado para redes de una sola persona o de un hogar.
analytics-shows-few = Cifras de una o dos personas
analytics-purpose = Para qué
analytics-purpose-hint = Lo verán los miembros. Obligatorio para recoger algo; hasta 280 caracteres.
analytics-monitoring-title = Esto es supervisar a personas
analytics-monitoring-body = Los dominios bloqueados y los datos por dispositivo cuentan como supervisión en la mayoría de los países. Haz una evaluación de impacto y, donde corresponda, acuérdalo con la representación de la plantilla antes de activarlo.
analytics-members-see = Lo que verán los miembros
analytics-notice-preview = Tu organización recoge: { $what }. Para qué: { $purpose }
analytics-domains-delay = Los dominios se empiezan a recoger un día después de guardar, para que todos los miembros reciban el aviso antes.
analytics-only-owners = Solo quien es propietario cambia la analítica.
analytics-save = Guardar
analytics-saved = Analítica guardada
analytics-requested = Pedido a { $approver }: se aplica cuando lo apruebe.
analytics-error-purpose = Escribe para qué se recogen los datos.
analytics-error-no-change = No cambiaste nada.
analytics-error-domains-off = La organización no recoge dominios.

analytics-dataset-queries = Consultas
analytics-dataset-lists = Listas
analytics-dataset-domains = Dominios
analytics-download-csv = Descargar CSV
analytics-no-exports-title = Aún no hay días para exportar
analytics-no-exports-body = Cada día queda listo cuando termina, en UTC.
analytics-exported = Archivo listo
analytics-export-failed = No se pudo exportar: { $e }
analytics-api = API para tu equipo de datos
analytics-api-body = Con un token de API con los permisos analytics:read y analytics:export, cada día es un archivo CSV:
analytics-export-audited = Cada exportación queda en el registro de auditoría.

analytics-card-title = Tu organización recibe estadísticas de DNS
analytics-card-body-counts = Cuántas consultas se bloquean cada hora, por lista. No qué dominios.
analytics-card-body-domains = Cuántas consultas se bloquean cada hora, por lista, y qué dominios bloqueados.
analytics-card-retention = Las guarda { $days } días; las leen quienes administran la red y quienes auditan.
analytics-see-sent = Ver lo que se envía
analytics-sent-lead = Esto es exactamente lo que este dispositivo envía a tu organización, una vez por hora; los valores en cero no se muestran. Nunca se envían los dominios que no se bloquearon ni las direcciones a las que te conectas.
analytics-open-hour = Esta hora, todavía abierta
analytics-buffered = Horas listas para enviar
analytics-hour = { $when }
analytics-list-n = Lista { $n }
analytics-nothing-sent-title = Nada pendiente de enviar
analytics-nothing-sent-body = Tu organización no recoge nada de este dispositivo ahora.
analytics-nothing-collected-title = No se recoge nada
analytics-nothing-collected-body = Esta red no recoge estadísticas de este dispositivo.
analytics-what-is-collected = Qué se recoge
analytics-readers = Quién lo lee
analytics-readers-value = Administración y auditoría
analytics-never = Nunca se recogen los dominios que no se bloquearon, el contenido ni los destinos de tu tráfico, tus direcciones ni con qué dispositivos hablas.
analytics-join-line = Esta red recoge estadísticas de este dispositivo: { $what }.
analytics-see-collected = Ver qué se recoge

analytics-notice-title = Tu organización recogerá más estadísticas
analytics-notice-body = Desde el { $when }: { $what }.
analytics-notice-action = Ver qué

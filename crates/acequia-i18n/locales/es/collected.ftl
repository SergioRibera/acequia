# Lo que la organización recoge de este dispositivo, por ámbito (Q20, Q22 a Q24).

# Dentro de una frase: "Esta red recoge estadísticas: filtro DNS (recuentos) y tráfico".
collected-name-dns = filtro DNS (recuentos)
collected-name-dns-domains = filtro DNS (recuentos y dominios bloqueados)
collected-name-connectivity = conectividad
collected-name-traffic = tráfico (recuentos)
collected-name-traffic-groups = tráfico (recuentos y entre grupos)
collected-name-policy = reglas de acceso
collected-name-exit = exit nodes
collected-name-inventory = datos del equipo

collected-title-dns = Filtro DNS
collected-title-connectivity = Conectividad
collected-title-traffic = Tráfico
collected-title-policy = Reglas de acceso
collected-title-exit = Exit nodes
collected-title-inventory = Datos del equipo

collected-detail-dns = Cuántas consultas hubo y cuántas bloqueó cada lista. No qué dominios.
collected-detail-dns-domains = Cuántas consultas hubo, cuántas bloqueó cada lista y qué dominios bloqueados se consultaron. Nunca los que no se bloquearon.
collected-detail-connectivity = Cuánto tiempo estás en línea, las reconexiones, a cuántos dispositivos llegas directo o por relay y cuánto tardan en responder.
collected-detail-traffic = Cuántos datos envías y recibes, por tipo, y qué puertos de este dispositivo reciben conexiones. No con quién ni qué.
collected-detail-traffic-groups = Cuántos datos envías y recibes, por tipo, qué puertos de este dispositivo reciben conexiones y cuántos datos van a cada grupo. Nunca a qué dispositivo ni qué contienen.
collected-detail-policy = Cuántas conexiones dejó entrar cada regla, y los dispositivos que este rechazó, hasta 16 por hora. El coordinador busca el motivo y descarta cuáles eran.
collected-detail-exit = Qué exit node usas, cuánto tiempo y con cuántos datos. Nunca hacia dónde. Si este dispositivo es un exit node, cuánto reenvía en total.
collected-detail-inventory = Sistema y su versión principal, tipo de equipo, procesador, versión de acequia y cuántas veces se inició o se cerró inesperadamente. Nunca el modelo, el nombre ni el número de serie.

collected-since = Desde el { $when }.
collected-starts = Empieza el { $when }.
collected-per-device = Se guardan también por dispositivo.
collected-shows-few = Se muestran cifras de una o dos personas.

# Lo que se envía (Q22): cada valor del informe.
sent-col-value = Valor
sent-nothing-yet = Todavía no hay nada que contar en esta hora.
sent-seconds = { $secs } s
sent-title-exit-serving = Como exit node
sent-title-stability = Inicios y cierres
sent-dns-mesh = Nombres de la red
sent-dns-cache = Respondidas de memoria
sent-dns-doh = Bloqueadas por reglas locales
sent-dns-canary = Consultas de control de Firefox
sent-dns-failures = Sin respuesta del servidor DNS
sent-dns-limited = Rechazadas por exceso
sent-dns-exit = Respondidas como exit node
sent-dns-override = Permitido: { $domain }
sent-up = Tiempo con la VPN activa
sent-session = Tiempo con el coordinador
sent-minutes-direct = Minutos por dispositivo, directo
sent-minutes-relayed = Minutos por dispositivo, por relay
sent-dials-direct = Conexiones directas
sent-dials-relayed = Conexiones por relay
sent-dials-failed = Conexiones fallidas
sent-rtt-under = Respuestas en menos de { $ms } ms
sent-rtt-over = Respuestas en { $ms } ms o más
sent-offline-under = Cortes de menos de { $secs } s
sent-offline-over = Cortes de { $secs } s o más
sent-locked = Tiempo con la conexión bloqueada
sent-locked-down = De ese tiempo, sin conexión
sent-switched-in = Cambios a esta red
sent-switched-out = Cambios a otra red
sent-scope-mesh = Red
sent-scope-exit-use = Por exit node
sent-scope-exit-serve = Como exit node
sent-volume-in = { $scope }, { $protocol } recibido
sent-volume-out = { $scope }, { $protocol } enviado
sent-volume = { $size }, { $packets } paq.
sent-gate-peak = Máximo en espera
sent-group = Grupo { $id }
sent-group-traffic = { $size }, { $flows } conex.
sent-rule = Regla { $id }
sent-rule-untagged = Sin regla identificada
sent-refused-device = Rechazado { $id }, { $protocol } { $port }
sent-packets = Paquetes
sent-exit-serving = Tiempo activo
sent-exit-served-out = Enviado a internet
sent-exit-served-in = Recibido de internet
sent-exit-used = Exit node { $id }, tiempo
sent-exit-used-out = Exit node { $id }, enviado
sent-exit-used-in = Exit node { $id }, recibido
sent-os = Sistema
sent-form = Tipo de equipo
sent-arch = Procesador
sent-product = Producto
sent-product-mobile = acequia para teléfono
sent-starts = Veces que se inició
sent-crashes = Cierres inesperados, { $component }

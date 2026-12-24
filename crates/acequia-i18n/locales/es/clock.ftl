moment-yesterday = ayer { $hour ->
    [1] a la
   *[other] a las
    } { $time }
moment-today = hoy { $hour ->
    [1] a la
   *[other] a las
    } { $time }
moment-tomorrow = mañana { $hour ->
    [1] a la
   *[other] a las
    } { $time }
moment-weekday = el { $day } { $hour ->
    [1] a la
   *[other] a las
    } { $time }
moment-date = el { $day } de { $month } { $hour ->
    [1] a la
   *[other] a las
    } { $time }
moment-until-today = hasta { $hour ->
    [1] la
   *[other] las
    } { $time }
moment-until = hasta { $moment }
moment-back-today = Vuelve { $hour ->
    [1] a la
   *[other] a las
    } { $time }
moment-back = Vuelve { $moment }
moment-active = Activa ahora, { $until }
moment-starts = Empieza { $moment }
moment-weekdays = Lunes a viernes
moment-every-day = Todos los días
moment-window = { $days }, { $from } a { $to }
moment-monday = lunes
moment-tuesday = martes
moment-wednesday = miércoles
moment-thursday = jueves
moment-friday = viernes
moment-saturday = sábado
moment-sunday = domingo
moment-january = enero
moment-february = febrero
moment-march = marzo
moment-april = abril
moment-may = mayo
moment-june = junio
moment-july = julio
moment-august = agosto
moment-september = septiembre
moment-october = octubre
moment-november = noviembre
moment-december = diciembre

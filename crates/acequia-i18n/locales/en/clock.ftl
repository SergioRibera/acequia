moment-yesterday = yesterday { $hour ->
   *[other] at
    } { $time }
moment-today = today { $hour ->
   *[other] at
    } { $time }
moment-tomorrow = tomorrow { $hour ->
   *[other] at
    } { $time }
moment-weekday = { $day } { $hour ->
   *[other] at
    } { $time }
moment-date = { $month } { $day } { $hour ->
   *[other] at
    } { $time }
moment-until-today = until { $hour ->
   *[other] { $time }
    }
moment-until = until { $moment }
moment-back-today = Back { $hour ->
   *[other] at
    } { $time }
moment-back = Back { $moment }
moment-active = Active now, { $until }
moment-starts = Starts { $moment }
moment-weekdays = Monday to Friday
moment-every-day = Every day
moment-window = { $days }, { $from } to { $to }
moment-monday = Monday
moment-tuesday = Tuesday
moment-wednesday = Wednesday
moment-thursday = Thursday
moment-friday = Friday
moment-saturday = Saturday
moment-sunday = Sunday
moment-january = January
moment-february = February
moment-march = March
moment-april = April
moment-may = May
moment-june = June
moment-july = July
moment-august = August
moment-september = September
moment-october = October
moment-november = November
moment-december = December

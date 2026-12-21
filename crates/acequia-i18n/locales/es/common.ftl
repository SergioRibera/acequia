## Palabras y formatos compartidos.

# Meses abreviados, para fechas como "22 de dic.".
month-short = { $month ->
    [1] ene.
    [2] feb.
    [3] mar.
    [4] abr.
    [5] may.
    [6] jun.
    [7] jul.
    [8] ago.
    [9] sept.
    [10] oct.
    [11] nov.
   *[12] dic.
}
# Un día de un mes, "22 de dic."; $month es el nombre corto de arriba.
date-day-month = { $day } de { $month }

# Cantidades, con el sustantivo en el número que corresponde.
count-devices = { $count ->
    [one] 1 dispositivo
   *[other] { $count } dispositivos
}
count-domains = { $count ->
    [one] 1 dominio
   *[other] { $count } dominios
}
count-active-f = { $count ->
    [one] 1 activa
   *[other] { $count } activas
}
count-active-m = { $count ->
    [one] 1 activo
   *[other] { $count } activos
}
count-lists = { $count ->
    [one] 1 lista
   *[other] { $count } listas
}
count-people = { $count ->
    [one] 1 persona
   *[other] { $count } personas
}

# Los dos últimos nombres de una lista: "devs y hogar", "a, b y c".
list-and = { $rest } y { $last }

# Cuánto hace que pasó algo.
ago-now = ahora
ago-minutes = hace { $n } min
ago-hours = hace { $n } h
ago-yesterday = ayer
ago-days = hace { $n } { $n ->
    [one] día
   *[other] días
}
ago-weeks = hace { $n } { $n ->
    [one] semana
   *[other] semanas
}
ago-months = hace { $n } { $n ->
    [one] mes
   *[other] meses
}
ago-over-a-year = hace más de un año

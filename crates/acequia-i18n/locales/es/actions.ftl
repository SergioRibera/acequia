# Lo que la persona lee de una acción que pidió otro programa.
actions-done = { $action }: listo
actions-waits = { $action }: falta que { $who } lo apruebe
actions-nothing = No hay nada para mostrar
actions-dns-on =
    El filtro DNS está activo: { $blocked ->
        [one] 1 nombre bloqueado
       *[other] { $blocked } nombres bloqueados
    } en el último día
actions-dns-off = El filtro DNS está apagado
actions-organization = Personas: { $people }. Grupos: { $groups }. Reglas de acceso: { $rules }. Dispositivos por aprobar: { $devices }.
actions-settings = Lo que un equipo informa de sus requisitos vale { $hours } h, los cambios esperan aprobación hasta { $days } días y los equipos vuelven a iniciar sesión cada { $again } días
actions-closing = acequia se está cerrando
actions-cancelled = Cancelado; lo que ya se había enviado puede aplicarse igual
actions-invitation-copied = La invitación está en el portapapeles por 2 minutos
actions-no-clipboard = Acá no hay un portapapeles privado, así que no se creó la invitación; hacela en la app
actions-in-the-app = Seguí en la ventana de acequia
actions-no-answer = { $device } no respondió

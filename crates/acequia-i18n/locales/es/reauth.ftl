reauth-title = Volver a iniciar sesión
reauth-access-expired = Venció el acceso de este dispositivo
reauth-access-expires-in = { $days ->
    [0] El acceso de este dispositivo vence hoy
    [one] El acceso de este dispositivo vence en 1 día
   *[other] El acceso de este dispositivo vence en { $days } días
}
reauth-sign-in-to-return = Iniciá sesión de nuevo y vuelve con su nombre, su dirección y sus permisos.
reauth-admin-has-to-renew = Pedile a un administrador que lo renueve. El dispositivo sigue registrado.
reauth-sign-in-to-keep = Iniciá sesión de nuevo antes de esa fecha para no quedar afuera.
reauth-ask-admin-before = Pedile a un administrador que lo renueve antes de esa fecha.
reauth-sign-in = Iniciar sesión
reauth-sign-in-again = Iniciar sesión de nuevo
reauth-nothing-due = Todo al día
reauth-nothing-due-body = Tu organización no te pide que vuelvas a iniciar sesión por ahora.
reauth-signed-in = Listo, este dispositivo sigue siendo tuyo
reauth-no-providers = Esta red no tiene proveedores de inicio de sesión. Un administrador renueva los dispositivos.
reauth-same-account = Usá la misma cuenta con la que este dispositivo está registrado.
reauth-what-it-does = Cada tanto, la persona de cada dispositivo vuelve a iniciar sesión. Si no lo hace, el dispositivo pierde el acceso hasta que lo haga; no pierde su nombre, su dirección ni sus grupos.
reauth-every-days = Cada cuántos días
reauth-every-days-hint = De 2 a 730. Con 0 nadie tiene que volver a iniciar sesión.
reauth-warn-days = Avisar con cuántos días
reauth-warn-days-hint = De 1 a 30, y menos que el período. Ningún dispositivo pierde el acceso antes de que pasen.
reauth-no-providers-title = Sin proveedores de inicio de sesión
reauth-no-providers-body = Nadie puede renovar su dispositivo iniciando sesión; lo hace un administrador.
reauth-without-provider = Personas sin proveedor
reauth-admin-renews = También vencen
reauth-admin-renews-hint = Invitados y personas sumadas a mano no tienen dónde iniciar sesión. Apagado, sus dispositivos no vencen; encendido, un administrador los renueva.
reauth-never-expire = Grupos que nunca vencen
reauth-never-expire-hint = Para servidores sin nadie enfrente. { $count ->
    [0] Ningún dispositivo está exento por su nombre.
    [one] Además hay 1 dispositivo exento por su nombre.
   *[other] Además hay { $count } dispositivos exentos por su nombre.
} Siempre queda al menos un dispositivo de un propietario con acceso.
reauth-devices-due = Vencidos o por vencer
reauth-expired = Vencido
reauth-in-days = { $days ->
    [0] Hoy
    [one] En 1 día
   *[other] En { $days } días
}
reauth-device-of = { $device }, de { $owner }
reauth-renew-hint = Tocá un dispositivo para renovarlo sin que su persona inicie sesión.
reauth-renewed = { $device } renovado
reauth-only-owners = Solo un propietario cambia cada cuánto vencen los dispositivos.
reauth-requested = Pedido enviado: lo aprueba { $approver }
reauth-more-exempt = { $count ->
    [one] Hay un grupo más que nunca vence y no aparece en esta lista.
   *[other] Hay { $count } grupos más que nunca vencen y no aparecen en esta lista.
}
reauth-internet-blocked = Internet está bloqueado
reauth-internet-blocked-body = Tu exit node no atiende a este dispositivo ahora, y sin él no sale nada. Para abrir la página de acceso, dejá de usarlo; después podés volver a elegirlo.
reauth-stop-using-exit-node = Dejar de usarlo

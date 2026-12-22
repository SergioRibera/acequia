//! Page 12 "Admin - Analítica": Q01 to Q15 with their empty states, and
//! the members' Q20 to Q24, light and dark, desktop and phone, Spanish
//! and English (`shoot` renders both).

use acequia::backend::mock::Scenario;
use acequia::backend::{AnalyticsDomainsSpec, AnalyticsMoreDomainsSpec, DnsLevel, TrafficLevel};
use acequia::ui::nav::{Route, Tab};

use super::{admin, dark, member, opts, phone, shoot};

fn domains(b: &acequia::backend::mock::MockBackend) {
    b.with_world(|w| w.analytics_level(DnsLevel::CountsAndDomains));
}

#[test]
fn summary() {
    shoot(
        "Q01-analitica-resumen",
        admin(Route::Analytics),
        |_| {},
        &["Analítica", "Bloqueadas hoy", "1 146 de 1 200 dispositivos"],
    );
    shoot(
        "DQ01-analitica-resumen",
        dark(admin(Route::Analytics)),
        |_| {},
        &["Bloqueadas hoy"],
    );
    shoot(
        "MQ01-analitica-resumen",
        phone(admin(Route::Analytics)),
        |_| {},
        &["Bloqueadas hoy"],
    );
    shoot(
        "Q01b-analitica-desactivada",
        admin(Route::Analytics),
        |b| b.with_world(|w| w.analytics_level(DnsLevel::Off)),
        &["La analítica está desactivada", "Activar"],
    );
    shoot(
        "Q01c-analitica-sin-datos",
        admin(Route::Analytics),
        |b| b.with_world(|w| w.analytics_empty()),
        &["Aún no hay datos"],
    );
}

#[test]
fn dns() {
    shoot(
        "Q02-analitica-dns",
        admin(Route::AnalyticsDns),
        |_| {},
        &[
            "Consultas y bloqueadas",
            "Bloqueadas por lista",
            "Bloqueos por día y hora",
        ],
    );
    shoot(
        "DQ02-analitica-dns",
        dark(admin(Route::AnalyticsDns)),
        |_| {},
        &["Consultas y bloqueadas"],
    );
    shoot(
        "MQ02-analitica-dns",
        phone(admin(Route::AnalyticsDns)),
        |_| {},
        &["Consultas y bloqueadas"],
    );
}

#[test]
fn domains_filters_settings_and_export() {
    shoot(
        "Q03-analitica-dominios",
        admin(Route::AnalyticsDomains),
        domains,
        &[
            "Solo se muestran dominios bloqueados por al menos 3 personas",
            "doubleclick.net",
        ],
    );
    shoot(
        "MQ03-analitica-dominios",
        phone(dark(admin(Route::AnalyticsDomains))),
        domains,
        &["doubleclick.net"],
    );
    shoot(
        "Q04-analitica-filtros",
        admin(Route::AnalyticsFilters),
        |_| {},
        &["Versiones de las listas por grupo, 30 días", "ventas"],
    );
    shoot(
        "Q13-analitica-ajustes",
        opts(
            Scenario::SoleAdmin,
            Some((Tab::Admin, Route::AnalyticsSettings)),
        ),
        domains,
        &[
            "Datos por dispositivo",
            "Esto es supervisar a personas",
            "Para qué",
        ],
    );
    shoot(
        "DQ13-analitica-ajustes",
        dark(opts(
            Scenario::SoleAdmin,
            Some((Tab::Admin, Route::AnalyticsSettings)),
        )),
        |_| {},
        &["Datos por dispositivo"],
    );
    shoot(
        "Q14-analitica-exportar",
        admin(Route::AnalyticsExport),
        |_| {},
        &["Descargar CSV", "API para tu equipo de datos"],
    );
}

#[test]
fn members() {
    shoot(
        "Q21-dns-lo-que-se-recoge",
        member(Some((Tab::Dns, Route::Dns))),
        |_| {},
        &[
            "Tu organización recibe estadísticas de DNS",
            "Ver lo que se envía",
        ],
    );
    shoot(
        "Q22-lo-que-se-envia",
        member(Some((Tab::Dns, Route::AnalyticsSent))),
        domains,
        &["Esta hora, todavía abierta", "doubleclick.net"],
    );
    shoot(
        "MQ22-lo-que-se-envia",
        phone(dark(member(Some((Tab::Dns, Route::AnalyticsSent))))),
        |_| {},
        &["Esta hora, todavía abierta"],
    );
    shoot(
        "Q24-privacidad-de-la-red",
        member(Some((Tab::Settings, Route::AnalyticsPrivacy))),
        |_| {},
        &[
            "Privacidad de la red",
            "Filtro DNS",
            "Reglas de acceso",
            "Datos del equipo",
            "Administración y auditoría",
        ],
    );
    shoot(
        "Q24b-privacidad-nada",
        member(Some((Tab::Settings, Route::AnalyticsPrivacy))),
        |b| b.with_world(|w| w.analytics_level(DnsLevel::Off)),
        &["No se recoge nada"],
    );
}

#[test]
fn connectivity_traffic_rules_and_alerts() {
    shoot(
        "Q05-analitica-conectividad",
        admin(Route::AnalyticsConnectivity),
        |_| {},
        &[
            "Conectividad",
            "Dispositivos activos",
            "Proporción por relay",
            "Ida y vuelta, mediana",
        ],
    );
    shoot(
        "DQ05-analitica-conectividad",
        dark(admin(Route::AnalyticsConnectivity)),
        |_| {},
        &["Caminos entre dispositivos"],
    );
    shoot(
        "MQ05-analitica-conectividad",
        phone(admin(Route::AnalyticsConnectivity)),
        |_| {},
        &["Dispositivos activos"],
    );
    shoot(
        "Q06-analitica-trafico",
        admin(Route::AnalyticsTraffic),
        |_| {},
        &["Bytes por ámbito", "Puertos servidos", "tcp 443"],
    );
    shoot(
        "Q06b-analitica-trafico-pares",
        admin(Route::AnalyticsTraffic),
        |b| {
            b.with_world(|w| {
                w.analytics_domains(AnalyticsDomainsSpec {
                    connectivity: true,
                    traffic: TrafficLevel::CountsAndGroupPairs,
                    policy: true,
                });
            });
        },
        &["Tráfico entre grupos", "ventas hacia devs"],
    );
    shoot(
        "DQ06-analitica-trafico",
        dark(admin(Route::AnalyticsTraffic)),
        |_| {},
        &["Paquetes descartados por motivo"],
    );
    shoot(
        "Q07-analitica-reglas",
        admin(Route::AnalyticsRules),
        |_| {},
        &[
            "Conexiones admitidas por regla",
            "Ventas al ERP",
            "Denegaciones por motivo",
            "Cobertura por regla",
        ],
    );
    shoot(
        "MQ07-analitica-reglas",
        phone(dark(admin(Route::AnalyticsRules))),
        |_| {},
        &["Ventas al ERP"],
    );
    shoot(
        "Q04b-analitica-horarios",
        admin(Route::AnalyticsFilters),
        |_| {},
        &["Horarios de las reglas", "Soporte en horario"],
    );
    shoot(
        "Q15-analitica-alertas",
        opts(
            Scenario::SoleAdmin,
            Some((Tab::Admin, Route::AnalyticsAlerts)),
        ),
        |_| {},
        &["Alertas", "Relay alto en ventas", "Nueva alerta"],
    );
    shoot(
        "Q15b-analitica-alertas-vacia",
        admin(Route::AnalyticsAlerts),
        |b| b.with_world(|w| w.analytics_no_alerts()),
        &["Sin alertas"],
    );
    shoot(
        "Q15c-analitica-nueva-alerta",
        opts(
            Scenario::SoleAdmin,
            Some((Tab::Admin, Route::AnalyticsAlert { id: None })),
        ),
        |_| {},
        &["Nueva alerta", "Qué vigilar", "Umbral"],
    );
    shoot(
        "DQ15-analitica-alertas",
        dark(admin(Route::AnalyticsAlerts)),
        |_| {},
        &["Relay alto en ventas"],
    );
    shoot(
        "Q13b-analitica-que-mas",
        opts(
            Scenario::SoleAdmin,
            Some((Tab::Admin, Route::AnalyticsCollect)),
        ),
        |_| {},
        &["Recoger conectividad", "Recoger reglas"],
    );
}

#[test]
fn exits_posture_enrollment_administration_and_integrations() {
    shoot(
        "Q08-analitica-exit-nodes",
        admin(Route::AnalyticsExits),
        |_| {},
        &[
            "Disponibilidad por exit node",
            "salida-mad",
            "Uso de exit nodes por grupo",
        ],
    );
    shoot(
        "DQ08-analitica-exit-nodes",
        dark(admin(Route::AnalyticsExits)),
        |_| {},
        &["Disponibilidad por exit node"],
    );
    shoot(
        "MQ08-analitica-exit-nodes",
        phone(admin(Route::AnalyticsExits)),
        |_| {},
        &["Disponibilidad por exit node"],
    );
    shoot(
        "Q08b-analitica-exit-nodes-sin-uso",
        admin(Route::AnalyticsExits),
        |b| {
            b.with_world(|w| {
                w.analytics_more_domains(AnalyticsMoreDomainsSpec {
                    exit: false,
                    inventory: true,
                });
            });
        },
        &["El uso de exit nodes no se recoge"],
    );
    shoot(
        "Q09-analitica-postura",
        admin(Route::AnalyticsPosture),
        |_| {},
        &[
            "Disco cifrado",
            "Dispositivos que no cumplen, por requisito",
        ],
    );
    shoot(
        "DQ09-analitica-postura",
        dark(admin(Route::AnalyticsPosture)),
        |_| {},
        &["Disco cifrado"],
    );
    shoot(
        "MQ09-analitica-postura",
        phone(admin(Route::AnalyticsPosture)),
        |_| {},
        &["Disco cifrado"],
    );
    shoot(
        "Q10-analitica-altas",
        admin(Route::AnalyticsEnrollment),
        |_| {},
        &[
            "De la invitación al dispositivo",
            "Registros por forma de entrar",
            "Inicios de sesión por proveedor",
        ],
    );
    shoot(
        "DQ10-analitica-altas",
        dark(admin(Route::AnalyticsEnrollment)),
        |_| {},
        &["De la invitación al dispositivo"],
    );
    shoot(
        "MQ10-analitica-altas",
        phone(admin(Route::AnalyticsEnrollment)),
        |_| {},
        &["De la invitación al dispositivo"],
    );
    shoot(
        "Q11-analitica-administracion",
        admin(Route::AnalyticsAdministration),
        |_| {},
        &["Solicitudes por resultado", "Cambios por tipo"],
    );
    shoot(
        "DQ11-analitica-administracion",
        dark(admin(Route::AnalyticsAdministration)),
        |_| {},
        &["Solicitudes por resultado"],
    );
    shoot(
        "MQ11-analitica-administracion",
        phone(admin(Route::AnalyticsAdministration)),
        |_| {},
        &["Solicitudes por resultado"],
    );
    shoot(
        "Q12-analitica-integraciones",
        admin(Route::AnalyticsIntegrations),
        |_| {},
        &["Llamadas a la API por día", "Llamadas por token"],
    );
    shoot(
        "DQ12-analitica-integraciones",
        dark(admin(Route::AnalyticsIntegrations)),
        |_| {},
        &["Llamadas a la API por día"],
    );
    shoot(
        "MQ12-analitica-integraciones",
        phone(admin(Route::AnalyticsIntegrations)),
        |_| {},
        &["Llamadas a la API por día"],
    );
    shoot(
        "Q13c-analitica-que-mas-flota",
        opts(
            Scenario::SoleAdmin,
            Some((Tab::Admin, Route::AnalyticsCollect)),
        ),
        |_| {},
        &["Recoger el uso de exit nodes", "Recoger el inventario"],
    );
}

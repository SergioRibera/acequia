use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Instant;

use acequia_core::{AliasTable, OrgDomain, OrgPrefix};
use acequia_dns::MeshDomains;

use super::*;
use crate::testing::NetmapFixture;

#[test]
fn the_plan_carries_the_node_its_organizations_and_the_stub() {
    let fx = NetmapFixture::default();
    let node = fx.device(0);
    let netmap = fx.netmap(node, &[1, 2]);
    let mut aliases = AliasTable::default();
    aliases.sync_netmap(&netmap, Instant::now());
    let domains = MeshDomains::new(fx.org(), OrgDomain::try_from("acme.example").unwrap());
    let plan = InterfacePlan::for_node(&netmap, &aliases, &domains, DEFAULT_MTU);

    let own_v4 = aliases.get(node).unwrap();
    assert_eq!(
        plan.addresses,
        [
            IpPrefix::host(IpAddr::V6(OrgPrefix::device_address(node))),
            IpPrefix::host(IpAddr::V4(own_v4)),
        ]
    );
    let routes: BTreeSet<String> = plan.routes.iter().map(ToString::to_string).collect();
    assert!(routes.contains("100.64.0.0/10"), "{routes:?}");
    assert!(
        routes.contains(&format!("{}/48", OrgPrefix::from(fx.org()).network())),
        "{routes:?}"
    );
    assert_eq!(plan.routes.len(), 2, "one organization and the alias range");
    assert_eq!(plan.dns_server, IpAddr::V4(STUB_ADDR));
    assert!(plan.dns_domains.iter().any(|zone| zone == "acme.example"));
    assert_eq!(plan.mtu, DEFAULT_MTU);
}

#[test]
fn phones_get_the_mobile_budget_and_small_tables() {
    let config = NodeConfig::mobile("state".into());
    assert_eq!(config.outbound_budget, 2_900);
    assert!(config.conntrack.max_flows <= 8_192);
    assert!(config.resolver.cache.max_bytes <= 4 << 20);
    assert!(config.resolver.forward.max_answer_records <= 128);
}

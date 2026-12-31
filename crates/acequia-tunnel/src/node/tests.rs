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
    let plan = InterfacePlan::for_node(&netmap, &aliases, &domains, DEFAULT_MTU, false);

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
    assert_eq!(plan.dns_search, ["acme.example"]);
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

#[test]
fn a_full_tunnel_takes_the_default_routes_and_every_name() {
    let fx = NetmapFixture::default();
    let node = fx.device(0);
    let netmap = fx.netmap(node, &[1]);
    let mut aliases = AliasTable::default();
    aliases.sync_netmap(&netmap, Instant::now());
    let domains = MeshDomains::new(fx.org(), OrgDomain::try_from("acme.example").unwrap());
    let split = InterfacePlan::for_node(&netmap, &aliases, &domains, DEFAULT_MTU, false);
    let full = InterfacePlan::for_node(&netmap, &aliases, &domains, DEFAULT_MTU, true);

    let routes: BTreeSet<String> = full.routes.iter().map(ToString::to_string).collect();
    assert!(
        routes.contains("0.0.0.0/0") && routes.contains("::/0"),
        "{routes:?}"
    );
    assert_eq!(full.routes.len(), split.routes.len() + 2);
    assert_eq!(full.addresses, split.addresses);
    assert!(full.dns_domains.is_empty(), "every name goes to the stub");
    assert_eq!(full.dns_search, split.dns_search);
    assert_eq!(full.dns_server, IpAddr::V4(STUB_ADDR));

    // Where the stub cannot reach the exit node's resolver (iOS), the OS
    // asks it directly.
    let exit = IpAddr::V6(OrgPrefix::device_address(fx.device(1)));
    let direct = full.clone().resolving_through(exit);
    assert_eq!(direct.dns_server, exit);
    assert_eq!(direct.dns_domains, Vec::<String>::new());
    assert_eq!(direct.dns_search, full.dns_search);
    assert_eq!(direct.routes, full.routes);
}

#[test]
fn phones_download_blocklists_within_a_budget() {
    let phone = BlocklistConfig::phone("cache".into());
    assert!(!phone.from_private, "public list hosts only");
    let max_rules = phone.max_rules.expect("a phone bounds its filter");
    if cfg!(target_os = "ios") {
        assert!(max_rules * 8 <= 1 << 20 && phone.max_list_bytes <= 4 << 20);
    } else {
        assert!(max_rules * 8 <= 8 << 20 && phone.max_list_bytes <= 32 << 20);
    }
    let config = NodeConfig::mobile("state".into());
    assert_eq!(config.blocklists, None);
    assert!(!config.kill_switch);
    assert_eq!(
        config.stub_upstreams_in_tunnel,
        !cfg!(target_os = "ios"),
        "an iOS extension's own sockets never enter its tunnel"
    );
    assert_eq!(
        config.with_blocklists(phone.clone()).blocklists,
        Some(phone)
    );
}

//! Exit traffic between a client, its exit node and a peer that is not an
//! exit user, over the loopback data plane. The tests play the exit node's
//! kernel: they read what it forwards and inject its de-NATed replies.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;
use crate::exit::{ExitMode, ForwardPolicy};

struct ExitWorld {
    client: Node,
    exit: Node,
    other: Node,
    ids: [DeviceId; 3],
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

fn exit_world() -> ExitWorld {
    let fx = NetmapFixture::default();
    let ids = [fx.device(0), fx.device(1), fx.device(2)];
    let mut client_map = fx.netmap(ids[0], &[1, 2]);
    client_map.access.exits.insert(ids[1]);
    let mut exit_map = fx.netmap(ids[1], &[0, 2]);
    exit_map.access.exit_users.insert(ids[0]);
    let mut other_map = fx.netmap(ids[2], &[0, 1]);
    other_map.access.exits.insert(ids[1]);
    let client = node_with(&client_map, FrameFormat::Ip);
    let exit = node_with(&exit_map, FrameFormat::Ip);
    let other = node_with(&other_map, FrameFormat::Ip);
    let via = ExitMode {
        via: Some(ids[1]),
        serve: None,
    };
    client.engine.set_exit(via.clone());
    // Routes there, though the exit node does not list it as a user.
    other.engine.set_exit(via);
    exit.engine.set_exit(ExitMode {
        via: None,
        serve: Some(ForwardPolicy::default()),
    });
    let hub = LoopbackHub::default();
    let mut tasks = spawn(&client, &hub, ids[0]);
    tasks.extend(spawn(&exit, &hub, ids[1]));
    tasks.extend(spawn(&other, &hub, ids[2]));
    ExitWorld {
        client,
        exit,
        other,
        ids,
        _tasks: tasks,
    }
}

fn written(tun: &FakeTun) -> usize {
    tun.written.lock().unwrap().len()
}

#[tokio::test]
async fn internet_traffic_goes_through_the_exit_node_and_back() {
    let w = exit_world();
    let [client_id, exit_id, _] = w.ids;
    let own4 = w.client.aliases.get(client_id).unwrap();
    let public = Ipv4Addr::new(1, 1, 1, 1);
    w.client
        .tun
        .inject(ipv4(own4, public, proto::UDP, &udp(40000, 53, b"query")));
    // The exit node writes it with its alias of the client as source.
    let alias_at_exit = w.exit.aliases.get(client_id).unwrap();
    let out = w.exit.tun.wait_written(1).await;
    let header = IpHeader::parse(&out[0]).unwrap();
    assert_eq!(header.src, IpAddr::V4(alias_at_exit));
    assert_eq!(header.dst, IpAddr::V4(public));
    assert!(checksums_valid(&out[0]));
    assert_eq!(w.exit.engine.stats().forwarded, 1);

    // The kernel's de-NATed reply goes back to the client, source kept.
    w.exit.tun.inject(ipv4(
        public,
        alias_at_exit,
        proto::UDP,
        &udp(53, 40000, b"answer"),
    ));
    let back = w.client.tun.wait_written(1).await;
    let header = IpHeader::parse(&back[0]).unwrap();
    assert_eq!(header.src, IpAddr::V4(public));
    assert_eq!(header.dst, IpAddr::V4(own4));
    assert!(checksums_valid(&back[0]));

    // IPv6 the same way, without rewriting.
    let own6 = OrgPrefix::device_address(client_id);
    let public6: Ipv6Addr = "2606:4700::1111".parse().unwrap();
    w.client
        .tun
        .inject(ipv6(own6, public6, proto::UDP, &udp(40001, 443, b"q6")));
    let out = w.exit.tun.wait_written(2).await;
    assert_eq!(IpHeader::parse(&out[1]).unwrap().dst, IpAddr::V6(public6));
    w.exit
        .tun
        .inject(ipv6(public6, own6, proto::UDP, &udp(443, 40001, b"a6")));
    let back = w.client.tun.wait_written(2).await;
    assert_eq!(IpHeader::parse(&back[1]).unwrap().src, IpAddr::V6(public6));

    // Unsolicited internet traffic through the exit node is not admitted;
    // the exit node answers its users' DNS but keeps other ports shut.
    let filtered = w.client.engine.stats().filtered;
    w.exit.tun.inject(ipv4(
        public,
        alias_at_exit,
        proto::UDP,
        &udp(53, 999, b"unsolicited"),
    ));
    let exit6 = OrgPrefix::device_address(exit_id);
    w.client
        .tun
        .inject(ipv6(own6, exit6, proto::UDP, &udp(40002, 53, b"dns")));
    w.client
        .tun
        .inject(ipv6(own6, exit6, proto::TCP, &tcp(40003, 22, 1, 0x02, b"")));
    let out = w.exit.tun.wait_written(3).await;
    assert_eq!(IpHeader::parse(&out[2]).unwrap().dst, IpAddr::V6(exit6));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(written(&w.exit.tun), 3, "port 22 stays shut");
    assert_eq!(written(&w.client.tun), 2);
    assert_eq!(w.client.engine.stats().filtered, filtered + 1);
}

#[tokio::test]
async fn the_exit_node_forwards_only_its_users_to_public_destinations() {
    let w = exit_world();
    let [client_id, _, other_id] = w.ids;
    let own4 = w.client.aliases.get(client_id).unwrap();
    w.client.tun.inject(ipv4(
        own4,
        Ipv4Addr::new(192, 168, 1, 1),
        proto::UDP,
        &udp(1, 2, b"lan"),
    ));
    let other4 = w.other.aliases.get(other_id).unwrap();
    w.other.tun.inject(ipv4(
        other4,
        Ipv4Addr::new(1, 1, 1, 1),
        proto::UDP,
        &udp(1, 2, b"not a user"),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(written(&w.exit.tun), 0);
    let stats = w.exit.engine.stats();
    assert_eq!(stats.exit_refused, 1, "private destination");
    assert_eq!(stats.rejected, 1, "not an exit user");

    // Without an exit node in use, internet traffic is dropped.
    w.client.engine.set_exit(ExitMode::default());
    let unroutable = w.client.engine.stats().unroutable;
    w.client.tun.inject(ipv4(
        own4,
        Ipv4Addr::new(1, 1, 1, 1),
        proto::UDP,
        &udp(1, 2, b"x"),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(w.client.engine.stats().unroutable, unroutable + 1);
    assert_eq!(written(&w.exit.tun), 0);
}

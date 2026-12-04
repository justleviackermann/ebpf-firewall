use aya::maps::{HashMap, MapData};
use std::net::Ipv4Addr;

pub(crate) fn list_blocked(map: &HashMap<MapData, [u8; 4], u8>) -> anyhow::Result<()> {
    let mut ips = map.keys().collect::<Result<Vec<_>, _>>()?;
    ips.sort_unstable();
    println!("Manually blocked IPv4 addresses ({})", ips.len());
    for ip in ips { println!("  {}", Ipv4Addr::from(ip)); }
    Ok(())
}

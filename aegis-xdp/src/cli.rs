use aegis_xdp_common::{RateConfig, TokenBucketSnapshot, TrafficStats};
use aya::maps::{HashMap, MapData, PerCpuArray};
use std::net::Ipv4Addr;
use crate::config::{show_rate_config, update_rate_config};
use crate::stats::{read_stats, inspect_buckets};
use crate::blocklist::list_blocked;
pub(crate) fn handle_command(
    command: &str,
    blocklist: &mut HashMap<MapData, [u8; 4], u8>,
    stats_map: &PerCpuArray<MapData, TrafficStats>,
    rate_config: &mut HashMap<MapData, u8, RateConfig>,
    rate_limit: &HashMap<MapData, [u8; 4], TokenBucketSnapshot>,
) {
    let mut parts = command.split_whitespace();

    let Some(action) = parts.next() else {
        return;
    };
    match action {
        "help" => { print_help(); return; }
        "list" => { if let Err(e) = list_blocked(blocklist) { eprintln!("Failed to list: {e}"); } return; }
        "buckets" => { inspect_buckets(rate_limit); return; }
        "config" => { if let Err(e) = show_rate_config(rate_config) { eprintln!("Failed to read configuration: {e}"); } return; }
        "status" => {
            if let Err(e) = show_rate_config(rate_config) { eprintln!("Failed to read configuration: {e}"); }
            match blocklist.keys().collect::<Result<Vec<_>, _>>() {
                Ok(keys) => println!("Blocked IPs: {} / 1024", keys.len()),
                Err(e) => eprintln!("Blocklist count failed: {e}"),
            }
            match rate_limit.keys().collect::<Result<Vec<_>, _>>() {
                Ok(keys) => println!("Tracked IPs (approx.): {} (normal capacity: 10000)", keys.len()),
                Err(e) => eprintln!("Bucket count failed: {e}"),
            }
            return;
        }
        _ => {}
    }
    if action == "stats" {
        match read_stats(stats_map) {
            Ok(stats) => {
                println!("Total packets:   {}", stats.total);
                println!("Passed packets:  {}", stats.passed);
                println!("Dropped packets: {}", stats.dropped);
                println!("Aborted packets: {}", stats.aborted);
                println!("Total bytes:     {}", stats.bytes);
                println!("--- Drop reasons ---");
                println!("Blocklist drops:  {}", stats.blocklist_drops);
                println!("Rate limit drops: {}", stats.rate_limit_drops);

                println!("--- Fallback statistics ---");
                println!("Fallback hits:    {}", stats.fallback_hits);
                println!("Fallback passes:  {}", stats.fallback_passes);
                println!("Fallback drops:   {}", stats.fallback_drops);

            }
            Err(e) => {
                println!("Failed to read stats: {}", e);
            }
        }

        return;
    }
    if action == "rate" {
        let Some(rate) = parts.next() else {
            if let Err(e) = show_rate_config(rate_config) {
                println!("Failed to read configuration: {}", e);
            }
            return;
        };

        let Some(capacity) = parts.next() else {
            println!("Usage: rate <refill_rate> <capacity>");
            return;
        };
        let (Ok(rate), Ok(capacity)) = (rate.parse::<u64>(), capacity.parse::<u64>()) else {
            println!("Rate and capacity must be unsigned integers");
            return;
        };

        if parts.next().is_some() {
            println!("Usage: rate <refill_rate> <capacity>");
            return;
        }

        match update_rate_config(rate_config, rate, capacity) {
            Ok(()) => {
                println!(
                    "Rate updated: {} packets/sec, burst capacity: {}",
                    rate, capacity
                );
            }
            Err(e) => {
                println!("Failed to update rate: {}", e);
            }
        }

        return;
    }
    if !matches!(action, "block" | "unblock" | "add" | "remove") {
        println!("Unknown command: {action}. Type help.");
        return;
    }
    let Some(ip) = parts.next() else {
        println!("IP address is required");
        return;
    };

    let ip = match ip.parse::<Ipv4Addr>() {
        Ok(addr) => addr,
        Err(_) => {
            println!("Invalid IPv4 address");
            return;
        }
    };

    if parts.next().is_some() { println!("Usage: {action} <ip>"); return; }
    let key = ip.octets();
    match action {
        "block" | "add" => match blocklist.insert(key, 1, 0) {
            Ok(_) => println!("Blocked {}", ip),
            Err(e) => println!("Failed to block: {}", e),
        },

        "unblock" | "remove" => match blocklist.remove(&key) {
            Ok(_) => println!("Unblocked {}", ip),
            Err(e) => println!("Failed to unblock: {}", e),
        },

        _ => {
            println!("Unknown command: {}", action);
        }
    }
}

pub(crate) fn print_help() {
    println!("Commands: block <ip>, unblock <ip>, list, stats, buckets, config, rate <pps> <burst>, status, help");
}

use anyhow::Context as _;
use aegis_xdp_common::{RateConfig, TOKEN_SCALE};
use aya::maps::{HashMap, MapData};
pub(crate) fn create_rate_config(
    refill_rate: u64,
    capacity: u64,
    generation: u64,
) -> anyhow::Result<RateConfig> {
    anyhow::ensure!(refill_rate > 0, "Refill rate must be positive");

    anyhow::ensure!(capacity > 0, "Capacity must be positive");

    anyhow::ensure!(generation > 0, "Generation must be positive");

    let scaled_capacity = capacity
        .checked_mul(TOKEN_SCALE)
        .context("Capacity is too large")?;

    Ok(RateConfig {
        refill_rate,
        capacity: scaled_capacity,
        generation,
    })
}
pub(crate) fn update_rate_config(
    rate_config: &mut HashMap<MapData, u8, RateConfig>,
    refill_rate: u64,
    capacity: u64,
) -> anyhow::Result<()> {
    let current = rate_config.get(&0u8, 0)?;

    let generation = current
        .generation
        .checked_add(1)
        .context("Configuration generation overflow")?;

    let config = create_rate_config(refill_rate, capacity, generation)?;

    rate_config.insert(0u8, config, 0)?;

    Ok(())
}

pub(crate) fn show_rate_config(rate_config: &HashMap<MapData, u8, RateConfig>) -> anyhow::Result<()> {
    let config = rate_config.get(&0u8, 0)?;

    println!("Refill rate:    {} packets/sec", config.refill_rate);
    println!("Burst capacity: {} packets", config.capacity / TOKEN_SCALE);
    println!("Generation:     {}", config.generation);

    Ok(())
}


use std::env;
use std::process;

use agentlenslinux::driver::{AgentTag, Driver, FastFilter, FilterPrefix, ProbeInfo, ProcCtx};
use agentlenslinux::process::process_start_time_ns;
use agentlenslinux::rules::RuleEngine;

const DEFAULT_DEVICE: &str = "/dev/agentlens";
const USAGE: &str = "usage: agentlensctl [--device PATH] <command> [options]\n\
commands:\n\
  version\n\
  stats\n\
  probes\n\
  mask VALUE\n\
  load-filter [--mask VALUE] [--pid PID] [--uid UID] [--rate N] [--burst N] [--prefix PATH]...\n\
  clear-filter\n\
  update-ctx --pid PID [--start-time NS] [--session N] [--correlation N] [--conversation N] [--tool-call N]\n\
  agent-tag --pid PID [--start-time NS] [--session N] [--conversation N] [--tool-call N]\n\
  check-rules FILE";

fn main() {
    if let Err(error) = run() {
        eprintln!("agentlensctl: {error}");
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let raw = env::args().skip(1).collect::<Vec<_>>();
    if raw.is_empty() {
        return Err(USAGE.to_string());
    }
    let mut index = 0usize;
    let mut device = DEFAULT_DEVICE.to_string();
    while index < raw.len() {
        match raw[index].as_str() {
            "--device" => {
                index += 1;
                device = raw
                    .get(index)
                    .ok_or_else(|| "--device requires a value".to_string())?
                    .clone();
                index += 1;
            }
            _ => break,
        }
    }
    let command = raw
        .get(index)
        .ok_or_else(|| "missing command".to_string())?
        .as_str();
    let args = &raw[index + 1..];

    match command {
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        "check-rules" | "rules-check" => {
            let path = args
                .first()
                .ok_or_else(|| "check-rules requires a file path".to_string())?;
            let engine = RuleEngine::from_file(path)
                .map_err(|error| format!("rules check failed: {error}"))?;
            println!(
                "rules={} enabled={} ids={}",
                engine.rule_count(),
                engine.enabled_rule_count(),
                engine.rule_ids().join(",")
            );
            return Ok(());
        }
        _ => {}
    }

    let driver = Driver::open_control(&device)
        .map_err(|error| format!("failed to open {device}: {error}"))?;

    match command {
        "version" => {
            let info = driver
                .version()
                .map_err(|error| format!("GET_VERSION failed: {error}"))?;
            println!(
                "protocol={} abi={} hooks={} events={} kernel={}",
                info.protocol_version,
                info.abi_version,
                info.hook_count,
                info.event_count,
                info.kernel_release()
            );
        }
        "stats" => {
            let stats = driver
                .stats()
                .map_err(|error| format!("GET_STATS failed: {error}"))?;
            println!(
                "produced={} consumed={} dropped={} bytes_used={} bytes_total={} owner_active={}",
                stats.produced,
                stats.consumed,
                stats.dropped,
                stats.bytes_used,
                stats.bytes_total,
                stats.owner_active
            );
            println!(
                "produced_critical={} produced_normal={} dropped_critical={} dropped_normal={} filtered={} rate_limited={}",
                stats.produced_critical,
                stats.produced_normal,
                stats.dropped_critical,
                stats.dropped_normal,
                stats.filtered,
                stats.rate_limited
            );
        }
        "probes" => {
            let batch = driver
                .probes()
                .map_err(|error| format!("GET_PROBES failed: {error}"))?;
            let count = usize::try_from(batch.count)
                .unwrap_or(0)
                .min(batch.probes.len());
            let active = batch.probes[..count]
                .iter()
                .filter(|probe| probe.active != 0)
                .count();
            println!("active={active} total={count}");
            for probe in &batch.probes[..count] {
                println!(
                    "id={} active={} fallback={} result={} symbol={}",
                    probe.id,
                    probe.active != 0,
                    probe.flags & ProbeInfo::FLAG_FALLBACK != 0,
                    probe.result,
                    probe.symbol()
                );
            }
        }
        "mask" => {
            let value = args
                .first()
                .ok_or_else(|| "mask requires a value".to_string())?;
            let mask = parse_u64(value)?;
            driver
                .set_event_mask(mask)
                .map_err(|error| format!("SET_EVENT_MASK failed: {error}"))?;
            println!("mask={mask:#x}");
        }
        "load-filter" => {
            let filter = parse_fast_filter(args)?;
            driver
                .load_fast_filter(&filter)
                .map_err(|error| format!("LOAD_FAST_FILTER failed: {error}"))?;
            println!(
                "filter event_mask={:#x} pid={} uid={} rate_per_sec={} burst={} prefixes={}",
                filter.event_mask,
                filter.pid,
                filter.uid,
                filter.rate_per_sec,
                filter.burst,
                filter.prefix_count
            );
        }
        "clear-filter" => {
            driver
                .clear_fast_filter()
                .map_err(|error| format!("CLEAR_FAST_FILTER failed: {error}"))?;
            println!("filter cleared");
        }
        "update-ctx" => {
            let mut pid = None;
            let mut start_time = None;
            let mut session = 0u64;
            let mut correlation = 0u64;
            let mut conversation = 0u64;
            let mut tool_call = 0u64;
            let mut index = 0usize;
            while index < args.len() {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| format!("{} requires a value", args[index]))?;
                match args[index].as_str() {
                    "--pid" => pid = Some(parse_u32(value)?),
                    "--start-time" => start_time = Some(parse_u64(value)?),
                    "--session" | "--agent-session-id" => session = parse_u64(value)?,
                    "--correlation" | "--correlation-id" => correlation = parse_u64(value)?,
                    "--conversation" | "--conversation-id" => conversation = parse_u64(value)?,
                    "--tool-call" | "--tool-call-id" => tool_call = parse_u64(value)?,
                    other => return Err(format!("unknown update-ctx option: {other}")),
                }
                index += 2;
            }
            let pid = pid.ok_or_else(|| "update-ctx requires --pid".to_string())?;
            let start_time = match start_time {
                Some(value) => value,
                None => process_start_time_ns(pid)
                    .ok_or_else(|| format!("unable to resolve start time for pid {pid}"))?,
            };
            driver
                .update_proc_ctx(&ProcCtx {
                    pid,
                    flags: 0,
                    start_time,
                    agent_session_id: session,
                    correlation_id: correlation,
                    conversation_id: conversation,
                    tool_call_id: tool_call,
                })
                .map_err(|error| format!("UPDATE_PROC_CTX failed: {error}"))?;
            println!("context updated pid={pid} start_time={start_time}");
        }
        "agent-tag" => {
            let mut pid = None;
            let mut start_time = None;
            let mut session = 0u64;
            let mut conversation = 0u64;
            let mut tool_call = 0u64;
            let mut index = 0usize;
            while index < args.len() {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| format!("{} requires a value", args[index]))?;
                match args[index].as_str() {
                    "--pid" => pid = Some(parse_u32(value)?),
                    "--start-time" => start_time = Some(parse_u64(value)?),
                    "--session" | "--agent-session-id" => session = parse_u64(value)?,
                    "--conversation" | "--conversation-id" => conversation = parse_u64(value)?,
                    "--tool-call" | "--tool-call-id" => tool_call = parse_u64(value)?,
                    other => return Err(format!("unknown agent-tag option: {other}")),
                }
                index += 2;
            }
            let pid = pid.ok_or_else(|| "agent-tag requires --pid".to_string())?;
            let start_time = match start_time {
                Some(value) => value,
                None => process_start_time_ns(pid)
                    .ok_or_else(|| format!("unable to resolve start time for pid {pid}"))?,
            };
            driver
                .set_agent_tag(&AgentTag {
                    pid,
                    reserved: 0,
                    start_time,
                    agent_session_id: session,
                    conversation_id: conversation,
                    tool_call_id: tool_call,
                })
                .map_err(|error| format!("SET_AGENT_TAG failed: {error}"))?;
            println!("agent tag updated pid={pid} start_time={start_time}");
        }
        _ => return Err(format!("unknown command: {command}\n{USAGE}")),
    }
    Ok(())
}

fn parse_fast_filter(args: &[String]) -> Result<FastFilter, String> {
    let mut filter = FastFilter::default();
    let mut prefixes = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("{} requires a value", args[index]))?;
        match args[index].as_str() {
            "--mask" => filter.event_mask = parse_u64(value)?,
            "--pid" => filter.pid = parse_u32(value)?,
            "--uid" => filter.uid = parse_u32(value)?,
            "--rate" => {
                filter.rate_per_sec = u32::try_from(parse_u64(value)?)
                    .map_err(|_| format!("invalid rate: {value}"))?
            }
            "--burst" => {
                filter.burst = u32::try_from(parse_u64(value)?)
                    .map_err(|_| format!("invalid burst: {value}"))?
            }
            "--prefix" => prefixes.push(value.clone()),
            other => return Err(format!("unknown load-filter option: {other}")),
        }
        index += 2;
    }
    if filter.rate_per_sec > 1_000_000 || filter.burst > 1_000_000 {
        return Err("rate and burst must not exceed 1000000".into());
    }
    if filter.rate_per_sec != 0 && filter.burst == 0 {
        return Err("--burst must be non-zero when --rate is set".into());
    }
    if prefixes.len() > 64 {
        return Err("at most 64 prefixes are supported".into());
    }
    let mut offset = 0usize;
    for prefix in prefixes {
        let bytes = prefix.as_bytes();
        if bytes.is_empty() || bytes.contains(&0) {
            return Err("prefix must be non-empty and contain no NUL bytes".into());
        }
        if offset + bytes.len() > filter.prefix_data.len() {
            return Err("prefixes exceed 4096 bytes".into());
        }
        let slot = filter.prefix_count as usize;
        filter.prefixes[slot] = FilterPrefix {
            offset: offset as u32,
            length: bytes.len() as u32,
        };
        filter.prefix_data[offset..offset + bytes.len()].copy_from_slice(bytes);
        offset += bytes.len();
        filter.prefix_count += 1;
    }
    Ok(filter)
}

fn parse_u64(value: &str) -> Result<u64, String> {
    if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid number: {value}"))
    } else {
        value
            .parse::<u64>()
            .map_err(|_| format!("invalid number: {value}"))
    }
}

fn parse_u32(value: &str) -> Result<u32, String> {
    u32::try_from(parse_u64(value)?).map_err(|_| format!("invalid u32: {value}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_filter_prefixes() {
        let args = vec![
            "--mask".to_string(),
            "0xff".to_string(),
            "--rate".to_string(),
            "100".to_string(),
            "--burst".to_string(),
            "50".to_string(),
            "--prefix".to_string(),
            "/etc/".to_string(),
            "--prefix".to_string(),
            "/usr/bin/".to_string(),
        ];
        let filter = parse_fast_filter(&args).unwrap();
        assert_eq!(filter.event_mask, 0xff);
        assert_eq!(filter.prefix_count, 2);
        assert_eq!(&filter.prefix_data[..5], b"/etc/");
    }

    #[test]
    fn rejects_invalid_rate_configuration() {
        let args = vec!["--rate".to_string(), "10".to_string()];
        assert!(parse_fast_filter(&args).is_err());
    }
}

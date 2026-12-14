use serde::Deserialize;
use serde_yaml::Value as YamlValue;
use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::time::Duration;

use crate::model::{
    format_utc_ns, AttrValue, Event, EventContext, HostInfo, ALERT_SCHEMA, EVENT_PROCESS_EXEC,
};
use crate::process::ProcessTracker;

const RULE_SCHEMA_VERSION: u32 = 1;
const DEFAULT_RULE_WINDOW: Duration = Duration::from_secs(30);
const MAX_PARTIALS_PER_RULE: usize = 1024;
const DEFAULT_RULES_YAML: &str = include_str!("../../config/rules.yaml");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub alert_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub rule_version: u32,
    pub severity: String,
    pub message: String,
    pub tags: Vec<String>,
    pub event_id: String,
    pub related_event_ids: Vec<String>,
    pub event_type: String,
    pub sequence: u64,
    pub pid: u32,
    pub timestamp_realtime_ns: u64,
    pub timestamp_monotonic_ns: u64,
}

impl Alert {
    pub fn to_json(&self, event: &Event, ctx: &EventContext, host: &HostInfo) -> String {
        let value = serde_json::json!({
            "schema": ALERT_SCHEMA,
            "alert_id": &self.alert_id,
            "rule_id": &self.rule_id,
            "rule_name": &self.rule_name,
            "rule_version": self.rule_version,
            "severity": &self.severity,
            "message": &self.message,
            "tags": &self.tags,
            "host": host,
            "time": {
                "realtime_ns": event.timestamp_realtime_ns,
                "monotonic_ns": event.timestamp_monotonic_ns,
                "utc": format_utc_ns(event.timestamp_realtime_ns),
            },
            "process": {
                "pid": event.pid,
                "tgid": event.tgid,
                "tid": event.tid,
                "ppid": event.ppid,
                "uid": event.uid,
                "gid": event.gid,
                "start_time": event.start_time,
                "comm": event.attr_text("comm"),
                "exe": ctx.exe.as_deref(),
                "agent_session_id": event.session_id,
                "correlation_id": event.correlation_id,
                "conversation_id": event.conversation_id,
                "tool_call_id": event.tool_call_id,
            },
            "event_id": &self.event_id,
            "event_type": &self.event_type,
            "sequence": self.sequence,
            "related_event_ids": &self.related_event_ids,
        });
        serde_json::to_string(&value).expect("alert serialization cannot fail")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    version: Option<u32>,
    rules: Vec<RuleDefinition>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleDefinition {
    id: String,
    name: Option<String>,
    description: Option<String>,
    enabled: Option<bool>,
    severity: Option<String>,
    version: Option<u32>,
    window: Option<String>,
    #[serde(rename = "match")]
    single: Option<StepDefinition>,
    sequence: Option<Vec<StepDefinition>>,
    actions: Option<Vec<YamlValue>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepDefinition {
    event: String,
    #[serde(rename = "where")]
    predicate: Option<YamlValue>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    id: String,
    name: String,
    message: String,
    enabled: bool,
    severity: String,
    version: u32,
    window_ns: u64,
    steps: Vec<CompiledStep>,
    alert_enabled: bool,
    tags: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledStep {
    event: String,
    matchers: Vec<FieldMatcher>,
}

#[derive(Debug, Clone)]
struct FieldMatcher {
    field: String,
    operators: Vec<Operator>,
}

#[derive(Debug, Clone)]
enum Operator {
    Equals(Vec<Scalar>),
    Prefix(Vec<String>),
    Suffix(Vec<String>),
    Contains(Vec<String>),
    In(Vec<Membership>),
    NotIn(Vec<Membership>),
    Exists(bool),
    Gt(f64),
    Gte(f64),
    Lt(f64),
    Lte(f64),
}

#[derive(Debug, Clone)]
enum Scalar {
    Text(String),
    Int(i64),
    UInt(u64),
    Float(f64),
    Bool(bool),
}

#[derive(Debug, Clone)]
struct Membership {
    ip_net: Option<IpNet>,
    text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpNet {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

#[derive(Debug, Clone)]
enum FieldValue {
    Text(String),
    Int(i64),
    UInt(u64),
}

#[derive(Debug, Clone)]
struct PartialMatch {
    next_step: usize,
    root_pid: u32,
    root_start_time: u64,
    start_monotonic_ns: u64,
    event_ids: Vec<String>,
}

pub struct RuleEngine {
    rules: Vec<CompiledRule>,
    partials: Vec<Vec<PartialMatch>>,
}

impl RuleEngine {
    pub fn new() -> Self {
        Self::from_default().expect("embedded default rules are valid")
    }

    pub fn from_default() -> Result<Self, String> {
        Self::from_yaml_str(DEFAULT_RULES_YAML)
    }

    pub fn from_file(path: &str) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|error| format!("failed to read {path}: {error}"))?;
        Self::from_yaml_str(&content).map_err(|error| format!("{path}: {error}"))
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Self, String> {
        let value: YamlValue =
            serde_yaml::from_str(yaml).map_err(|error| format!("invalid YAML: {error}"))?;
        let definitions = parse_rule_file(value)?;
        let mut rules = Vec::with_capacity(definitions.len());
        let mut seen_ids = BTreeSet::new();
        for definition in definitions {
            let rule = compile_rule(definition)?;
            if !seen_ids.insert(rule.id.clone()) {
                return Err(format!("duplicate rule id `{}`", rule.id));
            }
            rules.push(rule);
        }
        let partials = vec![Vec::new(); rules.len()];
        Ok(Self { rules, partials })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn enabled_rule_count(&self) -> usize {
        self.rules.iter().filter(|rule| rule.enabled).count()
    }

    pub fn rule_ids(&self) -> Vec<&str> {
        self.rules.iter().map(|rule| rule.id.as_str()).collect()
    }

    pub fn evaluate(
        &mut self,
        event: &Event,
        ctx: &EventContext,
        tracker: &ProcessTracker,
    ) -> Vec<Alert> {
        let event_type = event.normalized_event_type();
        let now_monotonic = event.timestamp_monotonic_ns;
        let mut alerts = Vec::new();

        let rules = &self.rules;
        let partials = &mut self.partials;
        for (index, rule) in rules.iter().enumerate() {
            if !rule.enabled || !rule.alert_enabled {
                continue;
            }

            if rule.steps.len() == 1 {
                if step_matches(&rule.steps[0], &event_type, event, ctx) {
                    alerts.push(rule.make_alert(
                        event,
                        ctx,
                        &event_type,
                        vec![ctx.event_id.clone()],
                    ));
                }
                continue;
            }

            let states = &mut partials[index];
            states.retain(|partial| {
                now_monotonic.saturating_sub(partial.start_monotonic_ns) <= rule.window_ns
            });

            let mut completed = Vec::new();
            for partial in states.iter_mut() {
                if partial.next_step < rule.steps.len()
                    && step_matches(&rule.steps[partial.next_step], &event_type, event, ctx)
                    && same_lineage(partial, event, tracker)
                {
                    partial.event_ids.push(ctx.event_id.clone());
                    partial.next_step += 1;
                    if partial.next_step == rule.steps.len() {
                        completed.push(partial.event_ids.clone());
                    }
                }
            }
            states.retain(|partial| partial.next_step < rule.steps.len());

            for related_event_ids in completed {
                alerts.push(rule.make_alert(event, ctx, &event_type, related_event_ids));
            }

            if step_matches(&rule.steps[0], &event_type, event, ctx) {
                if states.len() >= MAX_PARTIALS_PER_RULE {
                    states.remove(0);
                }
                states.push(PartialMatch {
                    next_step: 1,
                    root_pid: event.pid,
                    root_start_time: event.start_time,
                    start_monotonic_ns: now_monotonic,
                    event_ids: vec![ctx.event_id.clone()],
                });
            }
        }

        alerts
    }
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CompiledRule {
    fn make_alert(
        &self,
        event: &Event,
        ctx: &EventContext,
        event_type: &str,
        related_event_ids: Vec<String>,
    ) -> Alert {
        Alert {
            alert_id: format!("{}:{}", ctx.event_id, self.id),
            rule_id: self.id.clone(),
            rule_name: self.name.clone(),
            rule_version: self.version,
            severity: self.severity.clone(),
            message: self.message.clone(),
            tags: self.tags.clone(),
            event_id: ctx.event_id.clone(),
            related_event_ids,
            event_type: event_type.to_string(),
            sequence: event.sequence,
            pid: event.pid,
            timestamp_realtime_ns: event.timestamp_realtime_ns,
            timestamp_monotonic_ns: event.timestamp_monotonic_ns,
        }
    }
}

fn parse_rule_file(value: YamlValue) -> Result<Vec<RuleDefinition>, String> {
    match value {
        YamlValue::Sequence(items) => items
            .into_iter()
            .enumerate()
            .map(|(index, item)| {
                serde_yaml::from_value::<RuleDefinition>(item)
                    .map_err(|error| format!("rule[{index}]: {error}"))
            })
            .collect(),
        YamlValue::Mapping(map) => {
            let has_rules = map.contains_key(YamlValue::String("rules".into()));
            let has_id = map.contains_key(YamlValue::String("id".into()));
            if has_rules {
                let file: RuleFile = serde_yaml::from_value(YamlValue::Mapping(map))
                    .map_err(|error| format!("rule file: {error}"))?;
                if let Some(version) = file.version {
                    if version != RULE_SCHEMA_VERSION {
                        return Err(format!(
                            "unsupported rule file version {version}; expected {RULE_SCHEMA_VERSION}"
                        ));
                    }
                }
                Ok(file.rules)
            } else if has_id {
                let rule: RuleDefinition = serde_yaml::from_value(YamlValue::Mapping(map))
                    .map_err(|error| format!("rule: {error}"))?;
                Ok(vec![rule])
            } else {
                Err("rule file must contain a `rules` list, a rule sequence, or a single rule with `id`"
                    .into())
            }
        }
        _ => Err("rule file root must be a YAML mapping or sequence".into()),
    }
}

fn compile_rule(definition: RuleDefinition) -> Result<CompiledRule, String> {
    let id = definition.id.trim().to_string();
    if id.is_empty() {
        return Err("rule id must not be empty".into());
    }
    let name = definition.name.unwrap_or_else(|| id.clone());
    let message = definition.description.unwrap_or_else(|| name.clone());
    let severity = definition.severity.unwrap_or_else(|| "medium".into());
    validate_severity(&severity).map_err(|error| format!("rule `{id}`: {error}"))?;
    let version = definition.version.unwrap_or(1);
    if version == 0 {
        return Err(format!("rule `{id}`: version must be greater than zero"));
    }
    let enabled = definition.enabled.unwrap_or(true);

    let steps = match (definition.single, definition.sequence) {
        (Some(step), None) => vec![compile_step(&id, step)?],
        (None, Some(steps)) => {
            if steps.is_empty() {
                return Err(format!("rule `{id}`: sequence must not be empty"));
            }
            steps
                .into_iter()
                .map(|step| compile_step(&id, step))
                .collect::<Result<Vec<_>, _>>()?
        }
        (Some(_), Some(_)) => {
            return Err(format!(
                "rule `{id}`: specify either `match` or `sequence`, not both"
            ))
        }
        (None, None) => return Err(format!("rule `{id}`: missing `match` or `sequence`")),
    };

    let window = match definition.window {
        Some(text) => {
            parse_duration(&text).map_err(|error| format!("rule `{id}`: window: {error}"))?
        }
        None => DEFAULT_RULE_WINDOW,
    };
    let window_ns = u64::try_from(window.as_nanos()).unwrap_or(u64::MAX);
    let (alert_enabled, tags) = parse_actions(definition.actions, &id)?;

    Ok(CompiledRule {
        id,
        name,
        message,
        enabled,
        severity,
        version,
        window_ns,
        steps,
        alert_enabled,
        tags,
    })
}

fn compile_step(rule_id: &str, definition: StepDefinition) -> Result<CompiledStep, String> {
    let event = normalize_event_name(&definition.event)
        .map_err(|error| format!("rule `{rule_id}`: {error}"))?;
    let matchers = parse_where(definition.predicate.as_ref())
        .map_err(|error| format!("rule `{rule_id}` ({event}): {error}"))?;
    Ok(CompiledStep { event, matchers })
}

fn validate_severity(severity: &str) -> Result<(), String> {
    match severity {
        "info" | "low" | "medium" | "high" | "critical" => Ok(()),
        _ => Err(format!(
            "unsupported severity `{severity}`; expected info, low, medium, high, or critical"
        )),
    }
}

fn normalize_event_name(name: &str) -> Result<String, String> {
    let normalized = name.trim().to_ascii_lowercase();
    let canonical = match normalized.as_str() {
        "process.create" => "process.create",
        "process.exit" => "process.exit",
        "process.exec" => "process.exec",
        "thread.create" => "thread.create",
        "thread.exit" => "thread.exit",
        "file.open" => "file.open",
        "file.write" => "file.write",
        "file.create" => "file.create",
        "file.read" => "file.read",
        "file.rename" => "file.rename",
        "file.delete" | "file.unlink" => "file.delete",
        "file.chmod" => "file.chmod",
        "file.chown" => "file.chown",
        "file.mount" => "file.mount",
        "image.elf_exec" | "image.load" => "image.elf_exec",
        "image.mprotect_exec" | "image.mprotect" => "image.mprotect_exec",
        "image.memfd" => "image.memfd",
        "image.module_load" | "image.module" => "image.module_load",
        "net.connect" | "network.connect" => "net.connect",
        "net.flow_established" | "network.flow_established" => "net.flow_established",
        "net.flow_closed" | "network.flow_closed" => "net.flow_closed",
        "net.flow_state" | "network.flow_state" => "net.flow_state",
        "net.bind" | "network.bind" => "net.bind",
        "net.accept" | "network.accept" => "net.accept",
        "net.udp" | "network.udp" => "net.udp",
        "net.dns_query" | "network.dns" | "network.dns_query" => "net.dns_query",
        "credential.change" | "credential.escalation" => "credential.change",
        "system.ptrace" | "ptrace" => "system.ptrace",
        _ => return Err(format!("unsupported event type `{name}`")),
    };
    Ok(canonical.to_string())
}

fn parse_actions(
    actions: Option<Vec<YamlValue>>,
    rule_id: &str,
) -> Result<(bool, Vec<String>), String> {
    let Some(actions) = actions else {
        return Ok((true, Vec::new()));
    };
    if actions.is_empty() {
        return Ok((true, Vec::new()));
    }

    let mut alert_enabled = false;
    let mut tags = Vec::new();
    for action in actions {
        match action {
            YamlValue::String(name) => match name.as_str() {
                "alert" => alert_enabled = true,
                "log" => {}
                "drop" | "suppress" | "deny" => {
                    return Err(format!(
                    "rule `{rule_id}`: action `{name}` is not implemented in the observe-only release"
                ))
                }
                other => return Err(format!("rule `{rule_id}`: unknown action `{other}`")),
            },
            YamlValue::Mapping(map) => {
                if map.len() != 1 {
                    return Err(format!(
                        "rule `{rule_id}`: action mapping must contain exactly one action"
                    ));
                }
                let (key, value) = map.into_iter().next().expect("mapping has one entry");
                let key = yaml_string(&key)
                    .map_err(|error| format!("rule `{rule_id}`: action key: {error}"))?;
                match key.as_str() {
                    "alert" => alert_enabled = true,
                    "log" => {}
                    "tag" => {
                        let tag = match value {
                            YamlValue::String(name) => name,
                            YamlValue::Mapping(tag_map) => tag_map
                                .get(YamlValue::String("name".into()))
                                .and_then(|value| value.as_str())
                                .map(str::to_string)
                                .ok_or_else(|| {
                                    format!(
                                        "rule `{rule_id}`: tag mapping requires a string `name`"
                                    )
                                })?,
                            _ => {
                                return Err(format!(
                                    "rule `{rule_id}`: tag action requires a name string"
                                ))
                            }
                        };
                        if !tag.is_empty() {
                            tags.push(tag);
                        }
                    }
                    other => return Err(format!("rule `{rule_id}`: unknown action `{other}`")),
                }
            }
            _ => {
                return Err(format!(
                    "rule `{rule_id}`: action must be a string or a mapping"
                ))
            }
        }
    }
    Ok((alert_enabled, tags))
}

fn parse_duration(text: &str) -> Result<Duration, String> {
    let value = text.trim();
    if value.is_empty() {
        return Err("duration must not be empty".into());
    }
    let (number, multiplier_ns) = if let Some(number) = value.strip_suffix("ms") {
        (number, 1_000_000u64)
    } else if let Some(number) = value.strip_suffix('s') {
        (number, 1_000_000_000u64)
    } else if let Some(number) = value.strip_suffix('m') {
        (number, 60_000_000_000u64)
    } else if let Some(number) = value.strip_suffix('h') {
        (number, 3_600_000_000_000u64)
    } else {
        (value, 1_000_000_000u64)
    };
    let number: u64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration `{text}`"))?;
    if number == 0 {
        return Err("duration must be greater than zero".into());
    }
    let nanos = number
        .checked_mul(multiplier_ns)
        .ok_or_else(|| format!("duration `{text}` is too large"))?;
    Ok(Duration::from_nanos(nanos))
}

fn parse_where(value: Option<&YamlValue>) -> Result<Vec<FieldMatcher>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let map = value
        .as_mapping()
        .ok_or_else(|| "`where` must be a mapping".to_string())?;
    let mut matchers = Vec::new();
    for (key, value) in map {
        let key = yaml_string(key).map_err(|error| format!("where key: {error}"))?;
        if key == "any" {
            return Err(
                "boolean `any` groups are not supported; use multiple operators under one field or separate rules"
                    .into(),
            );
        }

        if let Some((field, operator_name)) = split_operator_key(&key) {
            let operator = parse_operator(field, operator_name, value)?;
            add_operator(&mut matchers, field, operator);
        } else if value.is_mapping() {
            let submap = value.as_mapping().expect("mapping checked");
            if submap.is_empty() {
                return Err(format!("where field `{key}` has an empty operator mapping"));
            }
            for (operator_key, operator_value) in submap {
                let operator_name = yaml_string(operator_key)
                    .map_err(|error| format!("where field `{key}` operator: {error}"))?;
                if !is_operator_name(&operator_name) {
                    return Err(format!(
                        "where field `{key}`: unsupported operator `{operator_name}`"
                    ));
                }
                let operator = parse_operator(&key, &operator_name, operator_value)?;
                add_operator(&mut matchers, &key, operator);
            }
        } else {
            let operator = parse_operator(&key, "equals", value)?;
            add_operator(&mut matchers, &key, operator);
        }
    }
    Ok(matchers)
}

fn split_operator_key(key: &str) -> Option<(&str, &str)> {
    let (field, operator) = key.rsplit_once('.')?;
    if !field.is_empty() && is_operator_name(operator) {
        Some((field, operator))
    } else {
        None
    }
}

fn is_operator_name(name: &str) -> bool {
    matches!(
        name,
        "equals"
            | "prefix"
            | "suffix"
            | "contains"
            | "in"
            | "not_in"
            | "exists"
            | "gt"
            | "gte"
            | "lt"
            | "lte"
    )
}

fn add_operator(matchers: &mut Vec<FieldMatcher>, field: &str, operator: Operator) {
    if let Some(matcher) = matchers.iter_mut().find(|matcher| matcher.field == field) {
        matcher.operators.push(operator);
    } else {
        matchers.push(FieldMatcher {
            field: field.to_string(),
            operators: vec![operator],
        });
    }
}

fn parse_operator(field: &str, operator: &str, value: &YamlValue) -> Result<Operator, String> {
    match operator {
        "equals" => Ok(Operator::Equals(parse_scalar_list(value, field)?)),
        "prefix" => Ok(Operator::Prefix(parse_string_list(value, field)?)),
        "suffix" => Ok(Operator::Suffix(parse_string_list(value, field)?)),
        "contains" => Ok(Operator::Contains(parse_string_list(value, field)?)),
        "in" => Ok(Operator::In(parse_memberships(value, field)?)),
        "not_in" => Ok(Operator::NotIn(parse_memberships(value, field)?)),
        "exists" => Ok(Operator::Exists(parse_bool(value, field)?)),
        "gt" => Ok(Operator::Gt(parse_number(value, field)?)),
        "gte" => Ok(Operator::Gte(parse_number(value, field)?)),
        "lt" => Ok(Operator::Lt(parse_number(value, field)?)),
        "lte" => Ok(Operator::Lte(parse_number(value, field)?)),
        other => Err(format!("unsupported operator `{other}`")),
    }
}

fn parse_scalar_list(value: &YamlValue, field: &str) -> Result<Vec<Scalar>, String> {
    let values = yaml_sequence_or_single(value);
    let mut scalars = Vec::with_capacity(values.len());
    for value in values {
        let scalar = scalar_from_yaml(value, field)?;
        if let Scalar::Text(text) = &scalar {
            reject_wildcards_if_path(field, text)?;
        }
        scalars.push(scalar);
    }
    Ok(scalars)
}

fn parse_string_list(value: &YamlValue, field: &str) -> Result<Vec<String>, String> {
    let values = yaml_sequence_or_single(value);
    let mut strings = Vec::with_capacity(values.len());
    for value in values {
        let text = match value {
            YamlValue::String(text) => text.clone(),
            _ => {
                return Err(format!(
                    "field `{field}`: expected a string or list of strings"
                ))
            }
        };
        reject_wildcards_if_path(field, &text)?;
        strings.push(text);
    }
    Ok(strings)
}

fn parse_memberships(value: &YamlValue, field: &str) -> Result<Vec<Membership>, String> {
    let values = yaml_sequence_or_single(value);
    let mut memberships = Vec::with_capacity(values.len());
    for value in values {
        let text = match scalar_from_yaml(value, field)? {
            Scalar::Text(text) => text,
            Scalar::Int(number) => number.to_string(),
            Scalar::UInt(number) => number.to_string(),
            Scalar::Float(number) => number.to_string(),
            Scalar::Bool(flag) => flag.to_string(),
        };
        let ip_net = parse_ip_net(&text).ok();
        if is_ip_field(field) && ip_net.is_none() {
            return Err(format!(
                "field `{field}`: `{text}` is not a valid IPv4/IPv6 address or CIDR"
            ));
        }
        memberships.push(Membership { ip_net, text });
    }
    Ok(memberships)
}

fn parse_bool(value: &YamlValue, field: &str) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| format!("field `{field}`: expected a boolean"))
}

fn parse_number(value: &YamlValue, field: &str) -> Result<f64, String> {
    match scalar_from_yaml(value, field)? {
        Scalar::Int(number) => Ok(number as f64),
        Scalar::UInt(number) => Ok(number as f64),
        Scalar::Float(number) => Ok(number),
        _ => Err(format!("field `{field}`: expected a number")),
    }
}

fn yaml_sequence_or_single(value: &YamlValue) -> Vec<&YamlValue> {
    match value {
        YamlValue::Sequence(items) => items.iter().collect(),
        other => vec![other],
    }
}

fn scalar_from_yaml(value: &YamlValue, field: &str) -> Result<Scalar, String> {
    match value {
        YamlValue::String(text) => Ok(Scalar::Text(text.clone())),
        YamlValue::Number(number) => {
            if let Some(value) = number.as_i64() {
                Ok(Scalar::Int(value))
            } else if let Some(value) = number.as_u64() {
                Ok(Scalar::UInt(value))
            } else if let Some(value) = number.as_f64() {
                Ok(Scalar::Float(value))
            } else {
                Err(format!("field `{field}`: invalid number"))
            }
        }
        YamlValue::Bool(flag) => Ok(Scalar::Bool(*flag)),
        YamlValue::Null => Err(format!("field `{field}`: null is not a valid value")),
        _ => Err(format!(
            "field `{field}`: expected a scalar value, not a nested mapping/sequence"
        )),
    }
}

fn yaml_string(value: &YamlValue) -> Result<String, String> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "expected a string key".into())
}

fn reject_wildcards_if_path(field: &str, text: &str) -> Result<(), String> {
    if is_path_field(field) && text.contains(['*', '?']) {
        return Err(format!(
            "field `{field}`: wildcards are not supported; use a literal prefix or value"
        ));
    }
    Ok(())
}

fn is_path_field(field: &str) -> bool {
    matches!(
        field,
        "path" | "file.path" | "image.path" | "exe" | "process.exe" | "process.executable"
    )
}

fn is_ip_field(field: &str) -> bool {
    matches!(
        field,
        "remote.ip"
            | "remote_ip"
            | "network.remote_ip"
            | "local.ip"
            | "local_ip"
            | "network.local_ip"
    )
}

fn parse_ip_net(text: &str) -> Result<IpNet, String> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let ip: IpAddr = address
        .parse()
        .map_err(|_| format!("invalid IP address `{address}`"))?;
    match ip {
        IpAddr::V4(address) => {
            let prefix = match prefix {
                Some(prefix) => prefix
                    .parse::<u8>()
                    .map_err(|_| format!("invalid IPv4 prefix `{prefix}`"))?,
                None => 32,
            };
            if prefix > 32 {
                return Err(format!("invalid IPv4 prefix length {prefix}"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Ok(IpNet::V4 {
                network: u32::from(address) & mask,
                prefix,
            })
        }
        IpAddr::V6(address) => {
            let prefix = match prefix {
                Some(prefix) => prefix
                    .parse::<u8>()
                    .map_err(|_| format!("invalid IPv6 prefix `{prefix}`"))?,
                None => 128,
            };
            if prefix > 128 {
                return Err(format!("invalid IPv6 prefix length {prefix}"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Ok(IpNet::V6 {
                network: u128::from(address) & mask,
                prefix,
            })
        }
    }
}

impl IpNet {
    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (IpNet::V4 { network, prefix }, IpAddr::V4(address)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                u32::from(address) & mask == network
            }
            (IpNet::V6 { network, prefix }, IpAddr::V6(address)) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                u128::from(address) & mask == network
            }
            _ => false,
        }
    }
}

fn step_matches(step: &CompiledStep, event_type: &str, event: &Event, ctx: &EventContext) -> bool {
    if step.event != event_type {
        return false;
    }
    step.matchers
        .iter()
        .all(|matcher| matcher_matches(matcher, event, ctx))
}

fn matcher_matches(matcher: &FieldMatcher, event: &Event, ctx: &EventContext) -> bool {
    let value = resolve_field(&matcher.field, event, ctx);
    matcher
        .operators
        .iter()
        .any(|operator| operator.matches(value.as_ref()))
}

fn same_lineage(partial: &PartialMatch, event: &Event, tracker: &ProcessTracker) -> bool {
    if event.pid == partial.root_pid {
        return partial.root_start_time == 0
            || event.start_time == 0
            || event.start_time == partial.root_start_time;
    }
    if !tracker.is_descendant(event.pid, partial.root_pid) {
        return false;
    }
    if let Some(current_root_start) = tracker.start_time_of(partial.root_pid) {
        if partial.root_start_time != 0
            && current_root_start != 0
            && current_root_start != partial.root_start_time
        {
            return false;
        }
    }
    true
}

impl Operator {
    fn matches(&self, value: Option<&FieldValue>) -> bool {
        if let Operator::Exists(expected) = self {
            return value.is_some() == *expected;
        }
        let Some(value) = value else {
            return false;
        };
        match self {
            Operator::Equals(patterns) => patterns
                .iter()
                .any(|pattern| scalar_matches(pattern, value)),
            Operator::Prefix(patterns) => {
                let text = value.as_text();
                patterns.iter().any(|prefix| text.starts_with(prefix))
            }
            Operator::Suffix(patterns) => {
                let text = value.as_text();
                patterns.iter().any(|suffix| text.ends_with(suffix))
            }
            Operator::Contains(patterns) => {
                let text = value.as_text();
                patterns.iter().any(|needle| text.contains(needle))
            }
            Operator::In(memberships) => memberships
                .iter()
                .any(|membership| membership_matches(membership, value)),
            Operator::NotIn(memberships) => !memberships
                .iter()
                .any(|membership| membership_matches(membership, value)),
            Operator::Gt(threshold) => value.as_f64().is_some_and(|number| number > *threshold),
            Operator::Gte(threshold) => value.as_f64().is_some_and(|number| number >= *threshold),
            Operator::Lt(threshold) => value.as_f64().is_some_and(|number| number < *threshold),
            Operator::Lte(threshold) => value.as_f64().is_some_and(|number| number <= *threshold),
            Operator::Exists(_) => unreachable!("handled above"),
        }
    }
}

fn membership_matches(membership: &Membership, value: &FieldValue) -> bool {
    if let Some(network) = membership.ip_net {
        if let Some(ip) = value.as_ip() {
            return network.contains(ip);
        }
    }
    value.as_text() == membership.text
}

fn scalar_matches(pattern: &Scalar, value: &FieldValue) -> bool {
    match (pattern, value) {
        (Scalar::Text(pattern), _) => value.as_text() == *pattern,
        (Scalar::Bool(pattern), _) => value.as_text().parse::<bool>().ok() == Some(*pattern),
        (Scalar::Int(pattern), FieldValue::Int(value)) => pattern == value,
        (Scalar::UInt(pattern), FieldValue::UInt(value)) => pattern == value,
        (Scalar::Int(pattern), FieldValue::UInt(value)) => {
            *pattern >= 0 && *pattern as u64 == *value
        }
        (Scalar::UInt(pattern), FieldValue::Int(value)) => *value >= 0 && *value as u64 == *pattern,
        (Scalar::Float(pattern), _) => value
            .as_f64()
            .is_some_and(|value| (value - pattern).abs() < f64::EPSILON),
        (Scalar::Int(pattern), FieldValue::Text(text)) => {
            text.parse::<i64>().ok() == Some(*pattern)
        }
        (Scalar::UInt(pattern), FieldValue::Text(text)) => {
            text.parse::<u64>().ok() == Some(*pattern)
        }
    }
}

impl FieldValue {
    fn as_text(&self) -> String {
        match self {
            FieldValue::Text(value) => value.clone(),
            FieldValue::Int(value) => value.to_string(),
            FieldValue::UInt(value) => value.to_string(),
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            FieldValue::Int(value) => Some(*value as f64),
            FieldValue::UInt(value) => Some(*value as f64),
            FieldValue::Text(value) => value.parse::<f64>().ok(),
        }
    }

    fn as_ip(&self) -> Option<IpAddr> {
        match self {
            FieldValue::Text(value) => value.parse::<IpAddr>().ok(),
            _ => None,
        }
    }
}

fn resolve_field(field: &str, event: &Event, ctx: &EventContext) -> Option<FieldValue> {
    let lower = field.to_ascii_lowercase();
    match lower.as_str() {
        "event" | "event_type" | "type" => Some(FieldValue::Text(event.normalized_event_type())),
        "pid" | "process.pid" => Some(FieldValue::UInt(u64::from(event.pid))),
        "tgid" | "process.tgid" => Some(FieldValue::UInt(u64::from(event.tgid))),
        "tid" | "process.tid" => Some(FieldValue::UInt(u64::from(event.tid))),
        "ppid" | "parent_pid" | "process.ppid" | "process.parent.pid" => {
            Some(FieldValue::UInt(u64::from(event.ppid)))
        }
        "uid" | "process.uid" | "user.id" => Some(FieldValue::UInt(u64::from(event.uid))),
        "gid" | "process.gid" => Some(FieldValue::UInt(u64::from(event.gid))),
        "agent_session_id" | "session_id" | "process.agent_session_id" => {
            Some(FieldValue::UInt(event.session_id))
        }
        "correlation_id" | "process.correlation_id" => Some(FieldValue::UInt(event.correlation_id)),
        "conversation_id" | "process.conversation_id" => {
            Some(FieldValue::UInt(event.conversation_id))
        }
        "tool_call_id" | "process.tool_call_id" => Some(FieldValue::UInt(event.tool_call_id)),
        "start_time" | "process.start_time" => Some(FieldValue::UInt(event.start_time)),
        "sequence" => Some(FieldValue::UInt(event.sequence)),
        "exe" | "process.exe" | "process.executable" | "executable" => ctx
            .exe
            .clone()
            .or_else(|| {
                if event.event_type == EVENT_PROCESS_EXEC {
                    event.attr_text("path").map(str::to_string)
                } else {
                    None
                }
            })
            .map(FieldValue::Text),
        "comm" | "process.comm" | "process.name" => event
            .attr_text("comm")
            .map(|value| FieldValue::Text(value.to_string())),
        "command_line" | "process.command_line" | "cmdline" | "argv" | "process.argv" => ctx
            .argv
            .as_ref()
            .map(|argv| FieldValue::Text(argv.join(" ")))
            .or_else(|| {
                event
                    .attr_text("command_line")
                    .map(|value| FieldValue::Text(value.to_string()))
            }),
        "path" | "file.path" | "image.path" | "process.path" => event
            .attr_text("path")
            .map(|value| FieldValue::Text(value.to_string())),
        "old_path" | "file.old_path" => event
            .attr_text("old_path")
            .map(|value| FieldValue::Text(value.to_string())),
        "new_path" | "file.new_path" => event
            .attr_text("new_path")
            .map(|value| FieldValue::Text(value.to_string())),
        "name" | "file.name" | "image.name" => event
            .attr_text("name")
            .or_else(|| event.attr_text("comm"))
            .map(|value| FieldValue::Text(value.to_string())),
        "mount_type" | "file.mount_type" => event
            .attr_text("mount_type")
            .map(|value| FieldValue::Text(value.to_string())),
        "dns_name" | "network.dns_name" => event
            .attr_text("dns_name")
            .map(|value| FieldValue::Text(value.to_string())),
        "length" | "file.length" => event.attr_u64("length").map(FieldValue::UInt),
        "offset" | "file.offset" => event.attr_u64("offset").map(FieldValue::UInt),
        "mode" | "file.mode" => event.attr_u64("mode").map(FieldValue::UInt),
        "inode" | "file.inode" => event.attr_u64("inode").map(FieldValue::UInt),
        "dev" | "file.dev" => event.attr_u64("dev").map(FieldValue::UInt),
        "flags" | "file.flags" | "image.flags" | "image.prot" | "prot" => Some(FieldValue::UInt(
            event
                .attr_u64("flags")
                .unwrap_or(u64::from(event.record_flags)),
        )),
        "record_flags" => Some(FieldValue::UInt(u64::from(event.record_flags))),
        "result" | "errno" => event.attr_i64("result").map(FieldValue::Int),
        "remote.ip" | "remote_ip" | "network.remote_ip" => {
            event.format_ip("remote_addr").map(FieldValue::Text)
        }
        "local.ip" | "local_ip" | "network.local_ip" => {
            event.format_ip("local_addr").map(FieldValue::Text)
        }
        "remote_port" | "remote.port" | "network.remote_port" | "network.destination.port" => {
            event.attr_u64("remote_port").map(FieldValue::UInt)
        }
        "local_port" | "local.port" | "network.local_port" | "network.source.port" => {
            event.attr_u64("local_port").map(FieldValue::UInt)
        }
        "protocol" | "network.protocol" | "network.transport" => {
            event.attr_u64("protocol").map(FieldValue::UInt)
        }
        "family" | "network.family" => event.attr_u64("family").map(FieldValue::UInt),
        "state" | "network.state" => event.attr_u64("state").map(FieldValue::UInt),
        "bytes" | "file.bytes" | "network.bytes" => event.attr_u64("bytes").map(FieldValue::UInt),
        "target_pid" | "ptrace.target_pid" => event.attr_u64("target_pid").map(FieldValue::UInt),
        "request" | "ptrace.request" => event.attr_u64("request").map(FieldValue::UInt),
        "old_uid" | "credential.old_uid" => event.attr_u64("old_uid").map(FieldValue::UInt),
        "new_uid" | "credential.new_uid" => event.attr_u64("new_uid").map(FieldValue::UInt),
        "old_gid" | "credential.old_gid" => event.attr_u64("old_gid").map(FieldValue::UInt),
        "new_gid" | "credential.new_gid" => event.attr_u64("new_gid").map(FieldValue::UInt),
        "old_caps" | "credential.old_caps" => event.attr_u64("old_caps").map(FieldValue::UInt),
        "new_caps" | "credential.new_caps" => event.attr_u64("new_caps").map(FieldValue::UInt),
        _ => {
            let attr_key = lower
                .strip_prefix("process.")
                .or_else(|| lower.strip_prefix("file."))
                .or_else(|| lower.strip_prefix("image."))
                .or_else(|| lower.strip_prefix("network."))
                .or_else(|| lower.strip_prefix("credential."))
                .or_else(|| lower.strip_prefix("ptrace."))
                .unwrap_or(lower.as_str());
            match event
                .attrs
                .get(attr_key)
                .or_else(|| event.attrs.get(&lower))
            {
                Some(AttrValue::Unsigned(value)) => Some(FieldValue::UInt(*value)),
                Some(AttrValue::Signed(value)) => Some(FieldValue::Int(*value)),
                Some(AttrValue::Text(value)) => Some(FieldValue::Text(value.clone())),
                Some(AttrValue::Bytes(value)) => Some(FieldValue::Text(hex_bytes(value))),
                None => None,
            }
        }
    }
}

fn hex_bytes(value: &[u8]) -> String {
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AttrValue, EVENT_FILE_WRITE, EVENT_IMAGE_MPROTECT, EVENT_NET_CONNECT, EVENT_PROCESS_CREATE,
    };
    use std::collections::BTreeMap;

    fn event(
        event_type: u32,
        pid: u32,
        ppid: u32,
        start_time: u64,
        monotonic_ns: u64,
        attrs: Vec<(&str, AttrValue)>,
    ) -> Event {
        let mut map = BTreeMap::new();
        for (key, value) in attrs {
            map.insert(key.to_string(), value);
        }
        Event {
            record_flags: 0,
            source_probe: 1,
            sequence: pid as u64,
            timestamp_realtime_ns: 1_700_000_000_000_000_000,
            timestamp_monotonic_ns: monotonic_ns,
            pid,
            tgid: pid,
            tid: pid,
            ppid,
            uid: 0,
            gid: 0,
            start_time,
            event_type,
            payload_bytes: 0,
            session_id: 0,
            correlation_id: 0,
            conversation_id: 0,
            tool_call_id: 0,
            attrs: map,
        }
    }

    fn ctx(id: &str, exe: Option<&str>) -> EventContext {
        EventContext {
            event_id: id.to_string(),
            exe: exe.map(str::to_string),
            argv: exe.map(|value| vec![value.to_string()]),
        }
    }

    fn process_exec(pid: u32, ppid: u32, start_time: u64, mono: u64, path: &str) -> Event {
        event(
            EVENT_PROCESS_EXEC,
            pid,
            ppid,
            start_time,
            mono,
            vec![
                ("comm", AttrValue::Text("proc".into())),
                ("path", AttrValue::Text(path.into())),
                ("result", AttrValue::Signed(0)),
            ],
        )
    }

    #[test]
    fn loads_default_rules() {
        let engine = RuleEngine::from_default().expect("default rules should load");
        assert!(engine.rule_count() >= 5);
        assert_eq!(engine.enabled_rule_count(), engine.rule_count());
        assert!(engine.rule_ids().contains(&"temporary_directory_exec"));
        assert!(engine.rule_ids().contains(&"web_server_shell_spawn"));
        assert!(engine
            .rule_ids()
            .contains(&"unexpected_outbound_connection"));
    }

    #[test]
    fn detects_temporary_execution() {
        let mut engine = RuleEngine::from_default().unwrap();
        let mut tracker = ProcessTracker::new(false);
        let event = process_exec(10, 1, 100, 100, "/tmp/dropper");
        let (exe, argv) = tracker.observe_and_resolve(&event);
        let context = EventContext {
            event_id: "01TEMPEXEC".into(),
            exe,
            argv,
        };
        let alerts = engine.evaluate(&event, &context, &tracker);
        let alert = alerts
            .iter()
            .find(|alert| alert.rule_id == "temporary_directory_exec")
            .expect("temporary execution rule should match");
        assert_eq!(alert.severity, "high");
        assert!(alert.tags.contains(&"temporary_execution".to_string()));
        assert_eq!(alert.event_type, "process.exec");
        assert_eq!(alert.related_event_ids, vec!["01TEMPEXEC".to_string()]);
    }

    #[test]
    fn detects_web_server_shell_child_within_window() {
        let mut engine = RuleEngine::from_default().unwrap();
        let mut tracker = ProcessTracker::new(false);

        let server = process_exec(20, 1, 100, 1_000_000_000, "/usr/sbin/nginx");
        let (exe, argv) = tracker.observe_and_resolve(&server);
        let ctx1 = EventContext {
            event_id: "01SERVER".into(),
            exe,
            argv,
        };
        assert!(engine.evaluate(&server, &ctx1, &tracker).is_empty());

        let shell = process_exec(21, 20, 200, 2_000_000_000, "/bin/sh");
        let (exe, argv) = tracker.observe_and_resolve(&shell);
        let ctx2 = EventContext {
            event_id: "01SHELL".into(),
            exe,
            argv,
        };
        let alerts = engine.evaluate(&shell, &ctx2, &tracker);
        let alert = alerts
            .iter()
            .find(|alert| alert.rule_id == "web_server_shell_spawn")
            .expect("web server shell rule should match");
        assert_eq!(alert.severity, "critical");
        assert_eq!(
            alert.related_event_ids,
            vec!["01SERVER".to_string(), "01SHELL".to_string()]
        );
    }

    #[test]
    fn sequence_rejects_late_or_unrelated_events() {
        let yaml = r#"
rules:
  - id: chain
    severity: high
    window: 2s
    sequence:
      - event: process.create
      - event: process.exec
    actions: [alert]
"#;
        let mut engine = RuleEngine::from_yaml_str(yaml).unwrap();
        let mut tracker = ProcessTracker::new(false);

        let root = event(EVENT_PROCESS_CREATE, 30, 1, 300, 1_000_000_000, vec![]);
        let root_ctx = ctx("01ROOT", None);
        assert!(engine.evaluate(&root, &root_ctx, &tracker).is_empty());

        let unrelated = process_exec(31, 999, 301, 1_500_000_000, "/bin/true");
        let (exe, argv) = tracker.observe_and_resolve(&unrelated);
        let unrelated_ctx = EventContext {
            event_id: "01UNREL".into(),
            exe,
            argv,
        };
        assert!(engine
            .evaluate(&unrelated, &unrelated_ctx, &tracker)
            .is_empty());

        let late = process_exec(32, 30, 302, 4_500_000_000, "/bin/true");
        let (exe, argv) = tracker.observe_and_resolve(&late);
        let late_ctx = EventContext {
            event_id: "01LATE".into(),
            exe,
            argv,
        };
        assert!(engine.evaluate(&late, &late_ctx, &tracker).is_empty());
    }

    #[test]
    fn detects_persistence_paths() {
        let mut engine = RuleEngine::from_default().unwrap();
        let tracker = ProcessTracker::new(false);
        for (path, expected) in [
            ("/etc/cron.d/agentlens", true),
            ("/root/.ssh/authorized_keys", true),
            ("/etc/ld.so.preload", true),
            ("/tmp/not-persistence", false),
        ] {
            let file_event = event(
                EVENT_FILE_WRITE,
                40,
                1,
                400,
                1,
                vec![
                    ("comm", AttrValue::Text("test".into())),
                    ("path", AttrValue::Text(path.into())),
                    ("length", AttrValue::Unsigned(4)),
                    ("result", AttrValue::Signed(4)),
                ],
            );
            let context = ctx("01FILE", None);
            let alerts = engine.evaluate(&file_event, &context, &tracker);
            let matched = alerts
                .iter()
                .any(|alert| alert.rule_id == "persistence_configuration_write");
            assert_eq!(matched, expected, "path {path}");
        }
    }

    #[test]
    fn detects_executable_memory_mapping() {
        let mut engine = RuleEngine::from_default().unwrap();
        let tracker = ProcessTracker::new(false);
        let mapping = event(
            EVENT_IMAGE_MPROTECT,
            50,
            1,
            500,
            1,
            vec![
                ("comm", AttrValue::Text("test".into())),
                ("path", AttrValue::Text("/tmp/mapping".into())),
                ("flags", AttrValue::Unsigned(5)),
                ("result", AttrValue::Signed(0)),
            ],
        );
        let alerts = engine.evaluate(&mapping, &ctx("01MAP", None), &tracker);
        assert!(alerts
            .iter()
            .any(|alert| alert.rule_id == "executable_memory_mapping"));
    }

    #[test]
    fn matches_public_and_private_cidr_connections() {
        let mut engine = RuleEngine::from_default().unwrap();
        let tracker = ProcessTracker::new(false);
        for (family, remote, expected) in [
            (2u32, vec![1u8, 1, 1, 1], true),
            (2, vec![10, 0, 0, 5], false),
            (
                10,
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1].to_vec(),
                true,
            ),
            (
                10,
                [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1].to_vec(),
                false,
            ),
        ] {
            let net_event = event(
                EVENT_NET_CONNECT,
                60,
                1,
                600,
                1,
                vec![
                    ("comm", AttrValue::Text("nginx".into())),
                    ("family", AttrValue::Unsigned(u64::from(family))),
                    ("protocol", AttrValue::Unsigned(6)),
                    ("remote_addr", AttrValue::Bytes(remote)),
                    ("remote_port", AttrValue::Unsigned(443)),
                    ("result", AttrValue::Signed(0)),
                ],
            );
            let server_ctx = ctx("01NET", Some("/usr/sbin/nginx"));
            let alerts = engine.evaluate(&net_event, &server_ctx, &tracker);
            let matched = alerts
                .iter()
                .any(|alert| alert.rule_id == "unexpected_outbound_connection");
            assert_eq!(matched, expected);

            let proxy_ctx = ctx("01PROXY", Some("/usr/bin/verge-mihomo"));
            let alerts = engine.evaluate(&net_event, &proxy_ctx, &tracker);
            assert!(!alerts
                .iter()
                .any(|alert| alert.rule_id == "unexpected_outbound_connection"));
        }
    }

    #[test]
    fn accepts_design_style_single_rule_and_aliases() {
        let yaml = r#"
id: webserver_shell_spawn
name: Web server spawns a shell
enabled: true
severity: high
window: 30s
sequence:
  - event: process.exec
    where:
      exe.prefix:
        - /usr/sbin/nginx
  - event: process.exec
    where:
      exe.prefix:
        - /bin/sh
actions:
  - alert
  - tag:
      name: suspicious_webserver_chain
"#;
        let engine = RuleEngine::from_yaml_str(yaml).expect("design style rule should parse");
        assert_eq!(engine.rule_count(), 1);
        assert_eq!(engine.rule_ids(), vec!["webserver_shell_spawn"]);

        let alias_yaml = r#"
rules:
  - id: aliases
    match:
      event: network.connect
      where:
        remote.ip.in: [1.1.1.0/24]
    actions: [alert]
"#;
        assert!(RuleEngine::from_yaml_str(alias_yaml).is_ok());
    }

    #[test]
    fn rejects_invalid_rules() {
        let duplicate = r#"
rules:
  - id: dup
    match:
      event: file.write
    actions: [alert]
  - id: dup
    match:
      event: file.open
    actions: [alert]
"#;
        assert!(RuleEngine::from_yaml_str(duplicate).is_err());

        let bad_cidr = r#"
rules:
  - id: bad-cidr
    match:
      event: net.connect
      where:
        remote.ip.in: [10.0.0.0/99]
    actions: [alert]
"#;
        assert!(RuleEngine::from_yaml_str(bad_cidr).is_err());

        let wildcard = r#"
rules:
  - id: wildcard
    match:
      event: process.exec
      where:
        exe.prefix: [/tmp/*]
    actions: [alert]
"#;
        assert!(RuleEngine::from_yaml_str(wildcard).is_err());

        let unknown_event = r#"
rules:
  - id: unknown
    match:
      event: file.truncate
    actions: [alert]
"#;
        assert!(RuleEngine::from_yaml_str(unknown_event).is_err());
    }

    #[test]
    fn alert_json_uses_linux_host_security_groups() {
        let mut engine = RuleEngine::from_default().unwrap();
        let mut tracker = ProcessTracker::new(false);
        let process_event = process_exec(70, 1, 700, 1, "/tmp/dropper");
        let (exe, argv) = tracker.observe_and_resolve(&process_event);
        let context = EventContext {
            event_id: "01ALERT".into(),
            exe,
            argv,
        };
        let alerts = engine.evaluate(&process_event, &context, &tracker);
        let alert = alerts
            .iter()
            .find(|alert| alert.rule_id == "temporary_directory_exec")
            .unwrap();
        let host = HostInfo::test_host();
        let value: serde_json::Value =
            serde_json::from_str(&alert.to_json(&process_event, &context, &host)).unwrap();
        assert_eq!(value["schema"], ALERT_SCHEMA);
        assert_eq!(value["rule_id"], "temporary_directory_exec");
        assert_eq!(value["host"]["hostname"], "ubuntu-lab");
        assert_eq!(value["event_id"], "01ALERT");
        assert_eq!(value["related_event_ids"][0], "01ALERT");
        assert_eq!(value["process"]["pid"], 70);
    }
}

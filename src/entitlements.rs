//! Works out the entitlements for the re-signed app: what the app asked for
//! before, limited to what the new profile allows.

use crate::profile::{matches, Profile};
use plist::{Dictionary, Value};

const FROM_PROFILE: [&str; 4] = [
    "application-identifier",
    "com.apple.developer.team-identifier",
    "get-task-allow",
    "beta-reports-active",
];
const KEYCHAIN: &str = "keychain-access-groups";

/// Returns the entitlements and the names of those that had to be dropped.
pub fn build(old: Option<&Dictionary>, profile: &Profile, old_id: &str, new_id: &str) -> (Dictionary, Vec<String>) {
    let allowed = &profile.entitlements;
    let mut out = Dictionary::new();
    let mut dropped = Vec::new();

    out.insert(FROM_PROFILE[0].into(), format!("{}.{new_id}", profile.prefix).into());
    out.insert(FROM_PROFILE[1].into(), profile.team_id.clone().into());
    for key in &FROM_PROFILE[2..] {
        if let Some(v) = allowed.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }

    let Some(old) = old else {
        // The app was unsigned, so there is no record of what it needs.
        // Grant what the profile states outright and skip its wildcards.
        for (key, v) in allowed {
            if !FROM_PROFILE.contains(&key.as_str()) && key != KEYCHAIN {
                if let Some(v) = without_wildcards(key, v) {
                    out.insert(key.clone(), v);
                }
            }
        }
        return (out, dropped);
    };

    let old_prefix = old
        .get(FROM_PROFILE[0])
        .and_then(Value::as_string)
        .and_then(|s| s.split_once('.'))
        .map(|(p, _)| p.to_string());
    let rewrite = |s: &str| -> String {
        let rest = old_prefix.as_deref().and_then(|p| s.strip_prefix(p)).and_then(|r| r.strip_prefix('.'));
        match rest {
            Some(r) if r == old_id => format!("{}.{new_id}", profile.prefix),
            Some(r) => format!("{}.{r}", profile.prefix),
            None => s.to_string(),
        }
    };

    for (key, wanted) in old {
        if FROM_PROFILE.contains(&key.as_str()) {
            continue;
        }
        let Some(rule) = allowed.get(key) else {
            dropped.push(key.clone());
            continue;
        };
        let rules: Option<Vec<&str>> = match rule {
            Value::String(s) => Some(vec![s]),
            Value::Array(a) => Some(a.iter().filter_map(Value::as_string).collect()),
            _ => None,
        };
        let ok = |s: &str| rules.as_ref().map_or(true, |r| r.iter().any(|p| matches(p, s)));
        match wanted {
            Value::Boolean(b) => {
                if *b && rule.as_boolean() == Some(false) {
                    dropped.push(key.clone());
                } else {
                    out.insert(key.clone(), wanted.clone());
                }
            }
            Value::String(s) => {
                let s = rewrite(s);
                if ok(&s) {
                    out.insert(key.clone(), s.into());
                } else if let Some(Value::String(v)) = without_wildcards(key, rule) {
                    // For example aps-environment: development becomes production.
                    out.insert(key.clone(), v.into());
                } else {
                    dropped.push(key.clone());
                }
            }
            Value::Array(items) => {
                let mut kept = Vec::new();
                for item in items {
                    match item.as_string().map(&rewrite) {
                        Some(s) if ok(&s) => kept.push(Value::String(s)),
                        Some(s) => dropped.push(format!("{key}: {s}")),
                        None => kept.push(item.clone()),
                    }
                }
                if !kept.is_empty() {
                    out.insert(key.clone(), kept.into());
                }
            }
            other => {
                out.insert(key.clone(), other.clone());
            }
        }
    }
    (out, dropped)
}

fn without_wildcards(key: &str, v: &Value) -> Option<Value> {
    match v {
        Value::String(s) if s.contains('*') => None,
        Value::Array(a) => {
            let a: Vec<Value> = a
                .iter()
                .filter(|x| !x.as_string().is_some_and(|s| s.contains('*')))
                .cloned()
                .collect();
            // The profile lists the choices here, but the app must carry a single one.
            if key.ends_with("-environment") {
                return a.into_iter().next();
            }
            (!a.is_empty()).then_some(Value::Array(a))
        }
        other => Some(other.clone()),
    }
}

//! Provisioning profiles (.mobileprovision).

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use plist::{Dictionary, Value};
use std::path::Path;

#[derive(Clone)]
pub struct Profile {
    pub raw: Vec<u8>,
    pub name: String,
    pub team_id: String,
    /// App ID prefix, usually the same as the team ID.
    pub prefix: String,
    /// Bundle ID the profile covers; may end in `*`.
    pub app_id: String,
    pub expires: Option<DateTime<Utc>>,
    pub entitlements: Dictionary,
    pub certificates: Vec<Vec<u8>>,
    pub kind: &'static str,
    pub app_store: bool,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

impl Profile {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path).with_context(|| format!("Cannot open {}", path.display()))?;
        Self::parse(raw).with_context(|| format!("Problem with the profile {}", path.display()))
    }

    pub fn parse(raw: Vec<u8>) -> Result<Self> {
        // The profile is a signed envelope around a plain XML property list.
        let start = find(&raw, b"<?xml").context("Not a provisioning profile")?;
        let end = find(&raw[start..], b"</plist>").context("The provisioning profile is damaged")? + start + 8;
        let v = Value::from_reader_xml(&raw[start..end]).context("The provisioning profile is damaged")?;
        let d = v.as_dictionary().context("The provisioning profile is damaged")?;

        let entitlements = d
            .get("Entitlements")
            .and_then(Value::as_dictionary)
            .cloned()
            .context("The profile has no entitlements")?;
        let full = match entitlements.get("application-identifier").and_then(Value::as_string) {
            Some(s) => s.to_string(),
            None => bail!("This is not an iOS profile (it has no application identifier)"),
        };
        let (prefix, app_id) = full.split_once('.').context("The profile's application identifier is invalid")?;
        let first = |key: &str| {
            d.get(key)
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_string)
                .map(str::to_string)
        };
        let flag = |key: &str| d.get(key).and_then(Value::as_boolean).unwrap_or(false);
        let debug = entitlements.get("get-task-allow").and_then(Value::as_boolean).unwrap_or(false);
        let (kind, app_store) = if flag("ProvisionsAllDevices") {
            ("Enterprise", false)
        } else if d.contains_key("ProvisionedDevices") {
            (if debug { "Development" } else { "Ad Hoc" }, false)
        } else {
            ("App Store", true)
        };

        Ok(Self {
            name: d.get("Name").and_then(Value::as_string).unwrap_or("(unnamed)").to_string(),
            team_id: first("TeamIdentifier").unwrap_or_else(|| prefix.to_string()),
            prefix: prefix.to_string(),
            app_id: app_id.to_string(),
            expires: d
                .get("ExpirationDate")
                .and_then(Value::as_date)
                .map(|t| DateTime::<Utc>::from(std::time::SystemTime::from(t))),
            certificates: d
                .get("DeveloperCertificates")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|c| c.as_data().map(<[u8]>::to_vec)).collect())
                .unwrap_or_default(),
            kind,
            app_store,
            entitlements,
            raw,
        })
    }

    pub fn is_wildcard(&self) -> bool {
        self.app_id.ends_with('*')
    }

    pub fn covers(&self, bundle_id: &str) -> bool {
        matches(&self.app_id, bundle_id)
    }

    /// The most specific profile that covers `bundle_id`.
    pub fn best<'a>(profiles: &'a [Profile], bundle_id: &str) -> Option<&'a Profile> {
        profiles
            .iter()
            .filter(|p| p.covers(bundle_id))
            .max_by_key(|p| (!p.is_wildcard(), p.app_id.len()))
    }
}

/// Match a value against a profile pattern, where a trailing `*` matches anything.
pub fn matches(pattern: &str, value: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(p) => value.starts_with(p) && value.len() > p.len(),
        None => pattern == value,
    }
}

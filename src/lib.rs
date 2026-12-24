//! Re-signs an iOS IPA with a certificate (.p12) and provisioning profile(s),
//! optionally changing the bundle identifier, version and build number.

mod entitlements;
mod identity;
mod package;
mod profile;
mod resign;

pub use profile::Profile;
pub use resign::{default_output, inspect, resign, AppInfo, Options};

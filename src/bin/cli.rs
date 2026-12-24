//! Command-line version, for build scripts.

use ipa_resigner::{default_output, resign, Options};
use std::path::PathBuf;

const USAGE: &str = "\
Usage: ipa-resigner-cli --ipa App.ipa --p12 cert.p12 --profile app.mobileprovision [options]

  --password <text>     Password of the .p12 (or set IPA_P12_PASSWORD)
  --profile <file>      Repeat for each app extension's profile
  --bundle-id <id>      New bundle identifier
  --version <x.y.z>     New version
  --build <n>           New build number
  --remove-extensions   Remove app extensions and Watch apps
  --out <file>          Output file (default: <name>-resigned.ipa)";

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(2)
}

fn main() {
    let mut o = Options {
        ipa: PathBuf::new(),
        p12: PathBuf::new(),
        password: std::env::var("IPA_P12_PASSWORD").unwrap_or_default(),
        profiles: vec![],
        output: PathBuf::new(),
        bundle_id: None,
        version: None,
        build: None,
        remove_extensions: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| fail(&format!("{a} needs a value\n\n{USAGE}")));
        match a.as_str() {
            "--ipa" => o.ipa = value().into(),
            "--p12" => o.p12 = value().into(),
            "--password" => o.password = value(),
            "--profile" => o.profiles.push(value().into()),
            "--bundle-id" => o.bundle_id = Some(value()),
            "--version" => o.version = Some(value()),
            "--build" => o.build = Some(value()),
            "--out" => o.output = value().into(),
            "--remove-extensions" => o.remove_extensions = true,
            _ => fail(USAGE),
        }
    }
    if o.ipa.as_os_str().is_empty() || o.p12.as_os_str().is_empty() || o.profiles.is_empty() {
        fail(USAGE);
    }
    if o.output.as_os_str().is_empty() {
        o.output = default_output(&o.ipa);
    }
    if let Err(e) = resign(&o, &mut |l| println!("{l}"), &mut |_| {}) {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

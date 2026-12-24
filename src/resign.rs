use crate::entitlements;
use crate::identity::Identity;
use crate::package::Package;
use crate::profile::Profile;
use anyhow::{anyhow, bail, Context, Result};
use apple_codesign::cryptography::DigestType;
use apple_codesign::{CodeSignatureFlags, MachFile, MachOSigner, SettingsScope, SigningSettings};
use chrono::Utc;
use plist::{Dictionary, Value};
use std::io::Cursor;
use std::path::{Path, PathBuf};

pub struct Options {
    pub ipa: PathBuf,
    pub p12: PathBuf,
    pub password: String,
    /// The profile for the app itself, then any for its extensions. Order does not matter.
    pub profiles: Vec<PathBuf>,
    pub output: PathBuf,
    /// `None` keeps the current value.
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub build: Option<String>,
    pub remove_extensions: bool,
}

pub struct AppInfo {
    pub name: String,
    pub bundle_id: String,
    pub version: String,
    pub build: String,
    pub extensions: Vec<String>,
}

pub fn default_output(ipa: &Path) -> PathBuf {
    let stem = ipa.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    ipa.with_file_name(format!("{stem}-resigned.ipa"))
}

fn read_plist(pkg: &mut Package, name: &str) -> Result<Dictionary> {
    let data = pkg.read(name)?;
    Value::from_reader(Cursor::new(data))
        .ok()
        .and_then(Value::into_dictionary)
        .with_context(|| format!("{name} is not a valid property list"))
}

fn text(d: &Dictionary, key: &str) -> String {
    d.get(key).and_then(Value::as_string).unwrap_or_default().to_string()
}

/// `Payload/Name.app/`
fn app_root(pkg: &Package) -> Result<String> {
    let mut roots: Vec<String> = pkg
        .files("Payload/")
        .iter()
        .filter_map(|n| {
            let mut parts = n.split('/');
            let app = parts.nth(1)?;
            (app.ends_with(".app") && parts.next() == Some("Info.plist") && parts.next().is_none())
                .then(|| format!("Payload/{app}/"))
        })
        .collect();
    match roots.len() {
        1 => Ok(roots.remove(0)),
        0 => bail!("No app found in this file. An IPA must contain Payload/<Name>.app."),
        _ => bail!("This IPA contains more than one app, which is not supported."),
    }
}

/// App extensions, app clips and Watch apps: the parts that need their own profile.
fn is_app_like(root: &str) -> bool {
    root.ends_with(".app/") || root.ends_with(".appex/")
}

struct Bundle {
    /// Directory inside the IPA, ending in `/`.
    root: String,
    exe: String,
    id: String,
}

/// Every signable bundle, the innermost ones first.
fn bundles(pkg: &mut Package, app: &str) -> Result<Vec<Bundle>> {
    let mut out = Vec::new();
    for plist in pkg.files(app).into_iter().filter(|n| n.ends_with("/Info.plist")) {
        let root = plist.trim_end_matches("Info.plist").to_string();
        let dir = root.trim_end_matches('/');
        if ![".app", ".appex", ".framework", ".xctest", ".bundle"].iter().any(|e| dir.ends_with(e)) {
            continue;
        }
        let Ok(info) = read_plist(pkg, &plist) else {
            if is_app_like(&root) {
                bail!("{plist} cannot be read");
            }
            continue;
        };
        let exe = format!("{root}{}", text(&info, "CFBundleExecutable"));
        if exe == root || !pkg.contains(&exe) || !is_macho(&pkg.head(&exe, 8)?) {
            if is_app_like(&root) {
                bail!("The program file of {root} is missing or is not an iOS binary");
            }
            continue; // A folder of resources, sealed as ordinary files.
        }
        out.push(Bundle { root, exe, id: text(&info, "CFBundleIdentifier") });
    }
    out.sort_by_key(|b| std::cmp::Reverse(b.root.matches('/').count()));
    Ok(out)
}

pub fn inspect(ipa: &Path) -> Result<AppInfo> {
    let mut pkg = Package::open(ipa)?;
    let app = app_root(&pkg)?;
    let info = read_plist(&mut pkg, &format!("{app}Info.plist"))?;
    let extensions = bundles(&mut pkg, &app)?
        .into_iter()
        .filter(|b| b.root != app && is_app_like(&b.root))
        .map(|b| b.id)
        .collect();
    let mut name = text(&info, "CFBundleDisplayName");
    if name.is_empty() {
        name = text(&info, "CFBundleName");
    }
    Ok(AppInfo {
        name,
        bundle_id: text(&info, "CFBundleIdentifier"),
        version: text(&info, "CFBundleShortVersionString"),
        build: text(&info, "CFBundleVersion"),
        extensions,
    })
}

fn check_bundle_id(id: &str) -> Result<()> {
    let ok = id.contains('.')
        && id.split('.').all(|p| !p.is_empty())
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    if !ok {
        bail!("\"{id}\" is not a valid bundle identifier. Use letters, digits, hyphens and dots, like com.company.app.");
    }
    Ok(())
}

fn check_version(what: &str, v: &str) -> Result<()> {
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() > 3 || parts.iter().any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_digit())) {
        bail!("\"{v}\" is not a valid {what}. Use one to three numbers separated by dots, like 1.4.2.");
    }
    Ok(())
}

fn is_macho(head: &[u8]) -> bool {
    if head.len() < 8 {
        return false;
    }
    match u32::from_be_bytes(head[..4].try_into().unwrap()) {
        0xcffa_edfe | 0xcefa_edfe => true,
        // Java class files share the universal-binary magic; their next field is far larger.
        0xcafe_babe => u32::from_be_bytes(head[4..8].try_into().unwrap()) < 20,
        _ => false,
    }
}

const MH_EXECUTE: u32 = 2;
const MH_DYLIB: u32 = 6;
const MH_BUNDLE: u32 = 8;

/// File type of the first slice, and whether any slice is App Store encrypted.
fn macho_facts(data: &[u8]) -> Option<(u32, bool)> {
    let le = |o: usize| Some(u32::from_le_bytes(data.get(o..o + 4)?.try_into().ok()?));
    let be = |o: usize| Some(u32::from_be_bytes(data.get(o..o + 4)?.try_into().ok()?));
    let slices: Vec<usize> = if be(0)? == 0xcafe_babe {
        (0..be(4)? as usize).map(|i| be(8 + i * 20 + 8).map(|v| v as usize)).collect::<Option<_>>()?
    } else {
        vec![0]
    };
    let mut kind = None;
    let mut encrypted = false;
    for base in slices {
        let header = if le(base)? == 0xfeed_facf { 32 } else { 28 };
        kind.get_or_insert(le(base + 12)?);
        let mut at = base + header;
        for _ in 0..le(base + 16)? {
            let (cmd, size) = (le(at)?, le(at + 4)? as usize);
            // LC_ENCRYPTION_INFO and LC_ENCRYPTION_INFO_64
            if (cmd == 0x21 || cmd == 0x2c) && le(at + 16)? != 0 {
                encrypted = true;
            }
            if size < 8 {
                return None;
            }
            at += size;
        }
    }
    kind.map(|k| (k, encrypted))
}

fn old_entitlements(data: &[u8]) -> Option<Dictionary> {
    let file = MachFile::parse(data).ok()?;
    let macho = file.iter_macho().next()?;
    let sig = macho.code_signature().ok()??;
    let ent = sig.entitlements().ok()??;
    Value::from_reader_xml(Cursor::new(ent.as_str().as_bytes())).ok()?.into_dictionary()
}

fn old_identifier(data: &[u8]) -> Option<String> {
    let file = MachFile::parse(data).ok()?;
    let macho = file.iter_macho().next()?;
    let sig = macho.code_signature().ok()??;
    let cd = sig.code_directory().ok()??;
    Some(cd.ident.to_string())
}

struct Signer<'a> {
    id: &'a Identity,
    team: String,
    apple: bool,
}

impl Signer<'_> {
    fn settings(&self) -> SigningSettings<'_> {
        let mut s = SigningSettings::default();
        s.set_signing_key(&self.id.key, self.id.cert.clone());
        if s.chain_apple_certificates().is_none() {
            for c in &self.id.chain {
                s.chain_certificate(c.clone());
            }
        }
        s.set_team_id(&self.team);
        s
    }

    fn sign(
        &self,
        data: &[u8],
        identifier: &str,
        info_plist: Option<Vec<u8>>,
        resources: Option<Vec<u8>>,
        entitlements: Option<&Dictionary>,
    ) -> Result<Vec<u8>> {
        let mut s = self.settings();
        let main = || SettingsScope::Main;
        s.set_binary_identifier(main(), identifier);
        s.set_code_signature_flags(main(), CodeSignatureFlags::empty());
        if self.apple {
            s.set_auto_designated_requirement(main());
        }
        if let Some(p) = info_plist {
            s.set_info_plist_data(main(), p);
        }
        if let Some(r) = resources {
            s.set_code_resources_data(main(), r);
        }
        if let Some(e) = entitlements {
            let mut xml = Vec::new();
            Value::Dictionary(e.clone()).to_writer_xml(&mut xml)?;
            s.set_entitlements_xml(main(), String::from_utf8(xml)?)?;
        }
        // Apps that still run on iOS 10 or older need SHA-1 digests as well.
        let file = MachFile::parse(data)?;
        let mut legacy = false;
        for m in file.iter_macho() {
            legacy |= match m.find_targeting()? {
                Some(t) => !t.platform.sha256_digest_support()?.matches(&t.minimum_os_version),
                None => true,
            };
        }
        if legacy {
            s.set_digest_type(main(), DigestType::Sha1);
            s.add_extra_digest(main(), DigestType::Sha256);
        }
        let mut out = Vec::with_capacity(data.len() + 128 * 1024);
        MachOSigner::new(data)?.write_signed_binary(&s, &mut out)?;
        Ok(out)
    }
}

/// Build `_CodeSignature/CodeResources`, using the rules Xcode applies to iOS bundles.
fn code_resources(pkg: &mut Package, bundle: &Bundle) -> Result<Vec<u8>> {
    let mut files = Dictionary::new();
    let mut files2 = Dictionary::new();
    for path in pkg.files(&bundle.root) {
        let rel = &path[bundle.root.len()..];
        if path == bundle.exe || rel.starts_with("_CodeSignature/") {
            continue;
        }
        if rel.ends_with(".lproj/locversion.plist") {
            continue;
        }
        let in2 = rel != "Info.plist" && rel != "PkgInfo" && rel.rsplit('/').next() != Some(".DS_Store");
        if pkg.is_symlink(&path) {
            if in2 {
                let target = String::from_utf8(pkg.read(&path)?)?;
                let mut d = Dictionary::new();
                d.insert("symlink".into(), target.into());
                files2.insert(rel.into(), d.into());
            }
            continue;
        }
        let h = pkg.hash(&path)?;
        let optional = !rel.starts_with("Base.lproj/") && rel.contains(".lproj/");
        let with_optional = |mut d: Dictionary| {
            if optional {
                d.insert("optional".into(), true.into());
            }
            d
        };
        let mut d = Dictionary::new();
        d.insert("hash".into(), Value::Data(h.sha1.clone()));
        files.insert(
            rel.into(),
            if optional { with_optional(d.clone()).into() } else { Value::Data(h.sha1) },
        );
        if in2 {
            d.insert("hash2".into(), Value::Data(h.sha256));
            files2.insert(rel.into(), with_optional(d).into());
        }
    }

    let rule = |flag: Option<&str>, weight: f64| {
        let mut d = Dictionary::new();
        if let Some(f) = flag {
            d.insert(f.into(), true.into());
        }
        d.insert("weight".into(), Value::Real(weight));
        Value::Dictionary(d)
    };
    let mut rules = Dictionary::new();
    rules.insert("^.*".into(), true.into());
    rules.insert("^.*\\.lproj/".into(), rule(Some("optional"), 1000.0));
    rules.insert("^.*\\.lproj/locversion.plist$".into(), rule(Some("omit"), 1100.0));
    rules.insert("^Base\\.lproj/".into(), rule(None, 1010.0));
    rules.insert("^version.plist$".into(), true.into());
    let mut rules2 = Dictionary::new();
    rules2.insert(".*\\.dSYM($|/)".into(), rule(None, 11.0));
    rules2.insert("^(.*/)?\\.DS_Store$".into(), rule(Some("omit"), 2000.0));
    rules2.insert("^.*".into(), true.into());
    rules2.insert("^.*\\.lproj/".into(), rule(Some("optional"), 1000.0));
    rules2.insert("^.*\\.lproj/locversion.plist$".into(), rule(Some("omit"), 1100.0));
    rules2.insert("^Base\\.lproj/".into(), rule(None, 1010.0));
    rules2.insert("^Info\\.plist$".into(), rule(Some("omit"), 20.0));
    rules2.insert("^PkgInfo$".into(), rule(Some("omit"), 20.0));
    rules2.insert("^embedded\\.provisionprofile$".into(), rule(None, 20.0));
    rules2.insert("^version\\.plist$".into(), rule(None, 20.0));

    let mut top = Dictionary::new();
    top.insert("files".into(), files.into());
    top.insert("files2".into(), files2.into());
    top.insert("rules".into(), rules.into());
    top.insert("rules2".into(), rules2.into());
    let mut out = Vec::new();
    Value::Dictionary(top).to_writer_xml(&mut out)?;
    Ok(out)
}

/// Point an embedded bundle's identifier at the new parent identifier.
fn renamed(id: &str, old_main: &str, new_main: &str) -> Option<String> {
    let rest = id.strip_prefix(old_main)?;
    (rest.is_empty() || rest.starts_with('.')).then(|| format!("{new_main}{rest}"))
}

fn rename_key(d: &mut Dictionary, key: &str, old_main: &str, new_main: &str) {
    if let Some(new) = d.get(key).and_then(Value::as_string).and_then(|v| renamed(v, old_main, new_main)) {
        d.insert(key.into(), new.into());
    }
}

/// `log` receives lines for the user; `progress` a percentage.
pub fn resign(opts: &Options, log: &mut dyn FnMut(String), progress: &mut dyn FnMut(u32)) -> Result<()> {
    let same = |a: &Path, b: &Path| match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    };
    if same(&opts.ipa, &opts.output) {
        bail!("The output file must be different from the original IPA.");
    }
    let given = |v: &Option<String>| v.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let (bundle_id, version, build) = (given(&opts.bundle_id), given(&opts.version), given(&opts.build));
    if let Some(id) = &bundle_id {
        check_bundle_id(id)?;
    }
    if let Some(v) = &version {
        check_version("version", v)?;
    }
    if let Some(v) = &build {
        check_version("build number", v)?;
    }

    // Profiles and certificate.
    if opts.profiles.is_empty() {
        bail!("Choose a provisioning profile.");
    }
    let profiles = opts.profiles.iter().map(|p| Profile::load(p)).collect::<Result<Vec<_>>>()?;
    let now = Utc::now();
    for p in &profiles {
        if let Some(e) = p.expires {
            if e < now {
                bail!("The profile \"{}\" expired on {}.", p.name, e.format("%d %b %Y"));
            }
        }
    }
    let identity = Identity::load(&opts.p12, &opts.password, &profiles[0].certificates)?;
    let expires = identity.cert.validity_not_after();
    if expires < now {
        bail!("The certificate \"{}\" expired on {}.", identity.name(), expires.format("%d %b %Y"));
    }
    log(format!("Certificate: {} (valid until {})", identity.name(), expires.format("%d %b %Y")));
    for p in &profiles {
        if !p.certificates.iter().any(|c| c == identity.cert.constructed_data()) {
            bail!(
                "The profile \"{}\" does not include the certificate \"{}\". Download a profile that was created with this certificate.",
                p.name,
                identity.name()
            );
        }
        if p.team_id != profiles[0].team_id {
            bail!("The profiles belong to different teams ({} and {}).", profiles[0].team_id, p.team_id);
        }
        log(format!("Profile: {} ({}, {}.{})", p.name, p.kind, p.prefix, p.app_id));
    }

    // Read the app.
    let mut pkg = Package::open(&opts.ipa)?;
    let app = app_root(&pkg)?;
    let info = read_plist(&mut pkg, &format!("{app}Info.plist"))?;
    let old_main = text(&info, "CFBundleIdentifier");
    if old_main.is_empty() {
        bail!("The app has no bundle identifier in its Info.plist.");
    }
    let new_main = bundle_id.unwrap_or_else(|| old_main.clone());

    if opts.remove_extensions {
        let gone: Vec<String> = bundles(&mut pkg, &app)?
            .into_iter()
            .filter(|b| b.root != app && is_app_like(&b.root))
            .map(|b| b.root)
            .collect();
        for root in gone {
            log(format!("Removed {}", root[app.len()..].trim_end_matches('/')));
            pkg.remove_tree(&root);
        }
    }
    if pkg.contains("iTunesMetadata.plist") {
        pkg.remove("iTunesMetadata.plist");
    }

    // Update identifiers and versions.
    let mut list = bundles(&mut pkg, &app)?;
    for b in list.iter_mut().filter(|b| is_app_like(&b.root)) {
        let name = format!("{}Info.plist", b.root);
        let mut d = read_plist(&mut pkg, &name)?;
        let before = d.clone();
        if b.root == app {
            d.insert("CFBundleIdentifier".into(), new_main.clone().into());
        } else {
            rename_key(&mut d, "CFBundleIdentifier", &old_main, &new_main);
            rename_key(&mut d, "WKCompanionAppBundleIdentifier", &old_main, &new_main);
            if let Some(attrs) = d
                .get_mut("NSExtension")
                .and_then(Value::as_dictionary_mut)
                .and_then(|x| x.get_mut("NSExtensionAttributes"))
                .and_then(Value::as_dictionary_mut)
            {
                rename_key(attrs, "WKAppBundleIdentifier", &old_main, &new_main);
            }
        }
        if let Some(v) = &version {
            d.insert("CFBundleShortVersionString".into(), v.clone().into());
        }
        if let Some(v) = &build {
            d.insert("CFBundleVersion".into(), v.clone().into());
        }
        b.id = text(&d, "CFBundleIdentifier");
        if d != before {
            let mut out = Vec::new();
            Value::Dictionary(d).to_writer_binary(&mut out)?;
            pkg.put(&name, out, false);
        }
    }
    let info = read_plist(&mut pkg, &format!("{app}Info.plist"))?;
    log(format!(
        "App: {} {} ({})",
        new_main,
        text(&info, "CFBundleShortVersionString"),
        text(&info, "CFBundleVersion")
    ));
    if new_main != old_main {
        log(format!("Bundle ID was: {old_main}"));
    }

    // Every app-like bundle needs a profile. Check them all before signing anything.
    if Profile::best(&profiles, &new_main).is_none() {
        let ids: Vec<&str> = profiles.iter().map(|p| p.app_id.as_str()).collect();
        bail!(
            "The profile is for \"{}\", but the app's bundle ID is \"{new_main}\". Enter a bundle ID that matches the profile, or choose another profile.",
            ids.join("\", \"")
        );
    }
    let missing: Vec<&str> = list
        .iter()
        .filter(|b| is_app_like(&b.root) && Profile::best(&profiles, &b.id).is_none())
        .map(|b| b.id.as_str())
        .collect();
    if !missing.is_empty() {
        bail!(
            "The app contains extensions that need their own profile: {}. Add those profiles, or tick \"Remove app extensions\".",
            missing.join(", ")
        );
    }

    let signer = Signer {
        apple: identity.cert_is_apple(),
        team: profiles[0].team_id.clone(),
        id: &identity,
    };
    if !signer.apple {
        log("Warning: this certificate was not issued by Apple, or by an Apple authority this tool does not know. The app may not install.".into());
    }
    progress(5);

    // Clear old signatures.
    for b in &list {
        pkg.remove_tree(&format!("{}_CodeSignature/", b.root));
        pkg.remove_tree(&format!("{}SC_Info/", b.root));
        pkg.remove(&format!("{}CodeResources", b.root));
        if is_app_like(&b.root) {
            let p = Profile::best(&profiles, &b.id).expect("checked above");
            pkg.put(&format!("{}embedded.mobileprovision", b.root), p.raw.clone(), false);
        }
    }

    // Innermost first: a bundle's seal covers everything inside it.
    let encrypted = |name: &str| {
        anyhow!("{name} is encrypted by the App Store and cannot be re-signed. Use an IPA exported from Xcode or your build system.")
    };
    let mains: Vec<String> = list.iter().map(|b| b.exe.clone()).collect();
    let loose: Vec<String> = pkg.files(&app).into_iter().filter(|n| !mains.contains(n)).collect();
    for name in loose {
        if pkg.is_symlink(&name) || !is_macho(&pkg.head(&name, 8)?) {
            continue;
        }
        let data = pkg.read(&name)?;
        let Some((kind, enc)) = macho_facts(&data) else { continue };
        if ![MH_EXECUTE, MH_DYLIB, MH_BUNDLE].contains(&kind) {
            continue;
        }
        let short = &name[app.len()..];
        if enc {
            return Err(encrypted(short));
        }
        log(format!("Signing {short}"));
        let file = name.rsplit('/').next().unwrap();
        let ident = old_identifier(&data).unwrap_or_else(|| file.trim_end_matches(".dylib").to_string());
        let signed = signer
            .sign(&data, &ident, None, None, None)
            .with_context(|| format!("Could not sign {short}"))?;
        pkg.put(&name, signed, true);
    }

    let count = list.len() as u32;
    for (n, b) in list.iter().enumerate() {
        let short = b.root[app.len()..].trim_end_matches('/');
        let short = if short.is_empty() { app["Payload/".len()..].trim_end_matches('/') } else { short };
        log(format!("Signing {short}"));
        let data = pkg.read(&b.exe)?;
        if macho_facts(&data).with_context(|| format!("{short} has a damaged program file"))?.1 {
            return Err(encrypted(short));
        }
        let ents = if is_app_like(&b.root) {
            let p = Profile::best(&profiles, &b.id).expect("checked above");
            // The identifier the old entitlements were written for.
            let old_id = renamed(&b.id, &new_main, &old_main).unwrap_or_else(|| b.id.clone());
            let (e, dropped) = entitlements::build(old_entitlements(&data).as_ref(), p, &old_id, &b.id);
            for d in dropped {
                log(format!("  Warning: the profile does not allow {d}; removed"));
            }
            Some(e)
        } else {
            None
        };
        let resources = code_resources(&mut pkg, b)?;
        let info = pkg.read(&format!("{}Info.plist", b.root))?;
        let signed = signer
            .sign(&data, &b.id, Some(info), Some(resources.clone()), ents.as_ref())
            .with_context(|| format!("Could not sign {short}"))?;
        pkg.put(&format!("{}_CodeSignature/CodeResources", b.root), resources, false);
        pkg.put(&b.exe, signed, true);
        progress(5 + 65 * (n as u32 + 1) / count);
    }

    // Write next to the target first, so a failure never leaves a broken IPA behind.
    log("Writing the new IPA...".into());
    let mut tmp = opts.output.clone().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let saved = pkg
        .save(&tmp, |n, total| progress(70 + (30 * n / total.max(1)) as u32))
        .and_then(|_| {
            std::fs::rename(&tmp, &opts.output)
                .with_context(|| format!("Cannot write to {}", opts.output.display()))
        });
    if saved.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    saved?;

    if let Some(p) = Profile::best(&profiles, &new_main) {
        if p.app_store {
            log("Note: this is an App Store profile. The IPA can be uploaded to App Store Connect, but not installed directly on a device.".into());
        }
    }
    log(format!("Done: {}", opts.output.display()));
    Ok(())
}

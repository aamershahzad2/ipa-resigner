<p align="center"><img src="assets/icon.png" width="128" alt="IPA Re-signer icon"></p>

<h1 align="center">IPA Re-signer</h1>

<p align="center">Re-sign iOS apps on Windows with your own certificate and provisioning profile. No Mac needed.</p>

<p align="center">
  <a href="https://github.com/aamershahzad2/ipa-resigner/releases/download/v1.0.0/IPA-Resigner.exe"><img src="docs/download.svg" width="300" alt="Download for Windows"></a><br>
  <sub>Version 1.0.0 · 64-bit Windows · 23 MB · no installation</sub>
</p>

<p align="center"><img src="docs/3-done.png" width="700" alt="IPA Re-signer after re-signing an app"></p>

## What it does

- Replaces the signature of an `.ipa` with yours, including its frameworks, libraries and app extensions
- Changes the bundle identifier, version and build number if you want
- Checks the certificate, profile and bundle identifier before signing, and says what is wrong
- Keeps the original file untouched and runs entirely on your computer: nothing is uploaded

## What you need

| File | Where it comes from |
| --- | --- |
| **IPA** | Exported from Xcode or your build system |
| **Certificate (`.p12`)** and its password | Your Apple development or distribution certificate, exported with its private key |
| **Provisioning profile (`.mobileprovision`)** | [Apple Developer account](https://developer.apple.com/account/resources/profiles/list), created with that same certificate |

## Download and start

1. Download **[IPA-Resigner.exe](https://github.com/aamershahzad2/ipa-resigner/releases/download/v1.0.0/IPA-Resigner.exe)**.
2. Double-click it to start. There is nothing to install.
3. If Windows shows "Windows protected your PC", click **More info**, then **Run anyway**. This appears because the program is not code-signed.

All versions are on the [Releases page](https://github.com/aamershahzad2/ipa-resigner/releases). You can also [build it from source](#build-from-source).

## How to use it

### 1. Choose your files

Choose the IPA, the certificate and the provisioning profile, and type the certificate password.
The app's current identifier and version appear in the log.
If the profile is only valid for a different bundle identifier, that identifier is filled in for you.

<img src="docs/1-choose-files.png" width="640" alt="IPA, certificate, password and profile filled in">

### 2. Set the options

- **Bundle identifier, Version, Build number:** leave them empty to keep the current values.
- **Extension profiles:** if the app has extensions (share, widgets, notifications, Watch), add a profile for each one. A wildcard profile covers them all.
- **Remove app extensions and Watch apps:** tick this if you have no profiles for them.

<img src="docs/2-options.png" width="640" alt="Extension profile, version and build number filled in">

### 3. Re-sign

Click **Re-sign IPA**. The new file is saved next to the original as `<name>-resigned.ipa`, unless you choose another place. **Open folder** shows it in Explorer.

The first picture on this page shows the result. Its log has a warning about the certificate because the demo uses a self-made test certificate.

### 4. Install it

Install the new IPA the way you normally do, for example with Apple Devices, Apple Configurator, or your device management system. For Development and Ad Hoc profiles, the device must be registered in the profile. An IPA signed with an App Store profile can only be uploaded to App Store Connect.

## If something goes wrong

| Message | What to do |
| --- | --- |
| The password is wrong, or the file is not a valid .p12 | Check the password, or export the certificate again |
| The profile does not include the certificate | Create or download a profile that uses this certificate |
| The profile is for "…", but the app's bundle ID is "…" | Enter a bundle identifier that matches the profile |
| The app contains extensions that need their own profile | Add those profiles, or remove the extensions |
| Encrypted by the App Store | Apps downloaded from the App Store cannot be re-signed. Use an IPA from your own build |
| The profile does not allow … ; removed | That capability (push, app groups, iCloud and so on) will not work until it is enabled for the App ID and the profile is created again |

## Command line

`ipa-resigner-cli` does the same for build scripts. To get it, [build it from source](#build-from-source):

```bat
set IPA_P12_PASSWORD=your-password
ipa-resigner-cli --ipa App.ipa --p12 certificate.p12 --profile App.mobileprovision ^
  --bundle-id com.example.app --version 2.3.1 --build 45 --out App-resigned.ipa
```

Repeat `--profile` for each extension, or use `--remove-extensions`.

## Build from source

Install [Rust](https://rustup.rs) with the Visual Studio C++ build tools, then:

```bat
git clone https://github.com/aamershahzad2/ipa-resigner.git
cd ipa-resigner
cargo build --release
```

Both programs are then in `target\release`.

## Status

Tested with a sample app and test certificates: every page hash, resource seal, entitlement and signature was checked with a separate script. It has not yet been confirmed with an Apple-issued certificate on a real iPhone. Reports are welcome in the issues.

## Use it responsibly

Only re-sign apps that you own or have permission to re-sign, and follow the terms of your Apple Developer account. This project is not affiliated with Apple.

## Credits

Signing is built on [apple-codesign](https://crates.io/crates/apple-codesign). The window uses [native-windows-gui](https://crates.io/crates/native-windows-gui).

## License

Free to use, change and share under the [MIT License](LICENSE).

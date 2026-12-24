#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app {
    use ipa_resigner::{default_output, inspect, resign, Options, Profile};
    use native_windows_gui as nwg;
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::thread;

    enum Msg {
        Log(String),
        Progress(u32),
        Finished(Result<PathBuf, String>),
    }

    const W: i32 = 700;
    const LABEL_X: i32 = 16;
    const FIELD_X: i32 = 170;
    const FIELD_W: i32 = 404;
    const BROWSE_X: i32 = 584;
    const ROW: i32 = 34;

    #[derive(Default)]
    struct Row {
        label: nwg::Label,
        input: nwg::TextInput,
        browse: nwg::Button,
    }

    #[derive(Default)]
    struct Ui {
        window: nwg::Window,
        font: nwg::Font,
        icon: nwg::Icon,
        ipa: Row,
        p12: Row,
        password: Row,
        profile: Row,
        extra: Row,
        bundle_id: Row,
        version: Row,
        build: Row,
        output: Row,
        remove_ext: nwg::CheckBox,
        start: nwg::Button,
        open_folder: nwg::Button,
        progress: nwg::ProgressBar,
        log: nwg::TextBox,
        notice: nwg::Notice,

        tx: RefCell<Option<Sender<Msg>>>,
        rx: RefCell<Option<Receiver<Msg>>>,
        busy: Cell<bool>,
        /// Set while a path comes from a file dialog, so it is not handled twice.
        picking: Cell<bool>,
        app_id: RefCell<String>,
        /// The last bundle ID this program filled in itself, so it can be replaced.
        suggested: RefCell<String>,
        lines: RefCell<Vec<String>>,
        last_output: RefCell<Option<PathBuf>>,
    }

    fn row(ui: &Ui, r: &mut Row, y: i32, label: &str, hint: &str, browse: bool) -> Result<(), nwg::NwgError> {
        nwg::Label::builder()
            .text(label)
            .position((LABEL_X, y + 3))
            .size((FIELD_X - LABEL_X - 6, 22))
            .parent(&ui.window)
            .build(&mut r.label)?;
        nwg::TextInput::builder()
            .placeholder_text(Some(hint))
            .position((FIELD_X, y))
            .size((if browse { FIELD_W } else { BROWSE_X + 100 - FIELD_X }, 25))
            .limit(4000)
            .parent(&ui.window)
            .build(&mut r.input)?;
        if browse {
            nwg::Button::builder()
                .text("Browse...")
                .position((BROWSE_X, y - 1))
                .size((100, 27))
                .parent(&ui.window)
                .build(&mut r.browse)?;
        }
        Ok(())
    }

    fn build() -> Result<Ui, nwg::NwgError> {
        let mut ui = Ui::default();
        nwg::Font::builder().family("Segoe UI").size(16).build(&mut ui.font)?;
        nwg::Font::set_global_default(Some(std::mem::take(&mut ui.font)));
        let resources = nwg::EmbedResource::load(None)?;
        nwg::Icon::builder()
            .source_embed(Some(&resources))
            .source_embed_id(1)
            .build(&mut ui.icon)?;
        nwg::Window::builder()
            .icon(Some(&ui.icon))
            .title("IPA Re-signer")
            .size((W, 640))
            .center(true)
            .flags(nwg::WindowFlags::WINDOW | nwg::WindowFlags::MINIMIZE_BOX)
            .build(&mut ui.window)?;

        // Take each row out while it is built, because `row` also needs the window.
        macro_rules! add {
            ($field:ident, $y:expr, $label:expr, $hint:expr, $browse:expr) => {{
                let mut r = Row::default();
                row(&ui, &mut r, $y, $label, $hint, $browse)?;
                ui.$field = r;
            }};
        }
        let mut y = 16;
        let mut next = || {
            y += ROW;
            y - ROW
        };
        add!(ipa, next(), "IPA file", "", true);
        add!(p12, next(), "Certificate (.p12)", "", true);
        add!(password, next(), "Certificate password", "", false);
        add!(profile, next(), "Provisioning profile", "", true);
        add!(extra, next(), "Extension profiles", "Only if the app has extensions", true);
        add!(bundle_id, next(), "Bundle identifier", "Leave empty to keep the current one", false);
        add!(version, next(), "Version", "Leave empty to keep the current one", false);
        add!(build, next(), "Build number", "Leave empty to keep the current one", false);
        add!(output, next(), "Save as", "", true);
        ui.password.input.set_password_char(Some('\u{25CF}'));

        let y = next();
        nwg::CheckBox::builder()
            .text("Remove app extensions and Watch apps")
            .position((FIELD_X, y))
            .size((400, 24))
            .parent(&ui.window)
            .build(&mut ui.remove_ext)?;
        let y = next() + 2;
        nwg::Button::builder()
            .text("Re-sign IPA")
            .position((FIELD_X, y))
            .size((160, 34))
            .parent(&ui.window)
            .build(&mut ui.start)?;
        nwg::Button::builder()
            .text("Open folder")
            .position((FIELD_X + 170, y))
            .size((130, 34))
            .enabled(false)
            .parent(&ui.window)
            .build(&mut ui.open_folder)?;
        let y = y + 46;
        nwg::ProgressBar::builder()
            .position((LABEL_X, y))
            .size((W - 2 * LABEL_X, 14))
            .range(0..100)
            .parent(&ui.window)
            .build(&mut ui.progress)?;
        nwg::TextBox::builder()
            .readonly(true)
            .flags(nwg::TextBoxFlags::VISIBLE | nwg::TextBoxFlags::VSCROLL | nwg::TextBoxFlags::AUTOVSCROLL | nwg::TextBoxFlags::TAB_STOP)
            .position((LABEL_X, y + 24))
            .size((W - 2 * LABEL_X, 640 - y - 24 - 16))
            .parent(&ui.window)
            .build(&mut ui.log)?;
        nwg::Notice::builder().parent(&ui.window).build(&mut ui.notice)?;

        let (tx, rx) = channel();
        ui.tx = RefCell::new(Some(tx));
        ui.rx = RefCell::new(Some(rx));
        Ok(ui)
    }

    impl Ui {
        fn say(&self, line: &str) {
            let mut lines = self.lines.borrow_mut();
            lines.push(line.to_string());
            self.log.set_text(&lines.join("\r\n"));
            self.log.scroll_lastline();
        }

        fn pick(&self, title: &str, filter: &str, action: nwg::FileDialogAction) -> Option<Vec<PathBuf>> {
            let mut dialog = nwg::FileDialog::default();
            nwg::FileDialog::builder()
                .title(title)
                .filters(filter)
                .multiselect(matches!(action, nwg::FileDialogAction::Open) && title.ends_with("extensions"))
                .action(action)
                .build(&mut dialog)
                .ok()?;
            if !dialog.run(Some(&self.window)) {
                return None;
            }
            if title.ends_with("extensions") {
                dialog.get_selected_items().ok().map(|v| v.into_iter().map(PathBuf::from).collect())
            } else {
                dialog.get_selected_item().ok().map(|p| vec![PathBuf::from(p)])
            }
        }

        fn ipa_chosen(&self, path: &Path) {
            self.output.input.set_text(&default_output(path).to_string_lossy());
            match inspect(path) {
                Ok(i) => {
                    let current = |v: &str| format!("Leave empty to keep {v}");
                    self.bundle_id.input.set_placeholder_text(Some(&current(&i.bundle_id)));
                    self.version.input.set_placeholder_text(Some(&current(&i.version)));
                    self.build.input.set_placeholder_text(Some(&current(&i.build)));
                    self.say(&format!("{}: {} {} ({})", i.name, i.bundle_id, i.version, i.build));
                    if !i.extensions.is_empty() {
                        self.say(&format!("It contains extensions: {}", i.extensions.join(", ")));
                    }
                    *self.app_id.borrow_mut() = i.bundle_id;
                    self.suggest_id();
                }
                Err(e) => self.say(&format!("Error: {e:#}")),
            }
        }

        fn profile_chosen(&self, path: &Path) {
            match Profile::load(path) {
                Ok(p) => {
                    self.say(&format!("Profile: {} ({}, for {})", p.name, p.kind, p.app_id));
                    self.suggest_id();
                }
                Err(e) => self.say(&format!("Error: {e:#}")),
            }
        }

        /// If the profile only fits one bundle ID, fill it in when the app has another.
        fn suggest_id(&self) {
            let typed = self.bundle_id.input.text();
            if !typed.is_empty() && typed != *self.suggested.borrow() {
                return;
            }
            let app = self.app_id.borrow().clone();
            let Ok(p) = Profile::load(Path::new(self.profile.input.text().trim())) else { return };
            let id = if app.is_empty() || p.is_wildcard() || p.covers(&app) { String::new() } else { p.app_id };
            self.bundle_id.input.set_text(&id);
            if !id.is_empty() {
                self.say(&format!("Bundle identifier set to {id}, because the profile is only valid for it."));
            }
            *self.suggested.borrow_mut() = id;
        }

        fn start(&self) {
            if self.busy.get() {
                return;
            }
            for (r, what) in [
                (&self.ipa, "the IPA file"),
                (&self.p12, "the certificate (.p12)"),
                (&self.profile, "the provisioning profile"),
                (&self.output, "where to save the new IPA"),
            ] {
                if r.input.text().trim().is_empty() {
                    nwg::modal_info_message(&self.window, "IPA Re-signer", &format!("Please choose {what}."));
                    r.input.set_focus();
                    return;
                }
            }
            let path = |r: &Row| PathBuf::from(r.input.text().trim().trim_matches('"'));
            let some = |r: &Row| Some(r.input.text()).filter(|s| !s.trim().is_empty());
            let mut profiles = vec![path(&self.profile)];
            profiles.extend(
                self.extra.input.text().split(';').map(str::trim).filter(|s| !s.is_empty()).map(PathBuf::from),
            );
            let opts = Options {
                ipa: path(&self.ipa),
                p12: path(&self.p12),
                password: self.password.input.text(),
                profiles,
                output: path(&self.output),
                bundle_id: some(&self.bundle_id),
                version: some(&self.version),
                build: some(&self.build),
                remove_extensions: self.remove_ext.check_state() == nwg::CheckBoxState::Checked,
            };
            if opts.output.exists() && opts.output != opts.ipa {
                let answer = nwg::modal_message(
                    &self.window,
                    &nwg::MessageParams {
                        title: "IPA Re-signer",
                        content: &format!("{} already exists. Replace it?", opts.output.display()),
                        buttons: nwg::MessageButtons::YesNo,
                        icons: nwg::MessageIcons::Question,
                    },
                );
                if answer != nwg::MessageChoice::Yes {
                    return;
                }
            }

            self.lines.borrow_mut().clear();
            self.say("Starting...");
            self.set_busy(true);
            self.progress.set_pos(0);
            let tx = self.tx.borrow().clone().expect("channel exists");
            let notice = self.notice.sender();
            thread::spawn(move || {
                let send = |m: Msg| {
                    let _ = tx.send(m);
                    notice.notice();
                };
                let mut last = 0;
                let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    resign(&opts, &mut |l| send(Msg::Log(l)), &mut |p| {
                        if p != last {
                            last = p;
                            send(Msg::Progress(p));
                        }
                    })
                }));
                send(Msg::Finished(match run {
                    Ok(Ok(())) => Ok(opts.output),
                    Ok(Err(e)) => Err(format!("{e:#}")),
                    Err(_) => Err("Unexpected problem while signing. The IPA may be damaged.".into()),
                }));
            });
        }

        fn set_busy(&self, busy: bool) {
            self.busy.set(busy);
            self.start.set_enabled(!busy);
            self.start.set_text(if busy { "Working..." } else { "Re-sign IPA" });
            self.open_folder.set_enabled(!busy && self.last_output.borrow().is_some());
        }

        fn drain(&self) {
            loop {
                let msg = match self.rx.borrow().as_ref().map(Receiver::try_recv) {
                    Some(Ok(m)) => m,
                    _ => return,
                };
                match msg {
                    Msg::Log(l) => self.say(&l),
                    Msg::Progress(p) => self.progress.set_pos(p),
                    Msg::Finished(Ok(path)) => {
                        *self.last_output.borrow_mut() = Some(path.clone());
                        self.set_busy(false);
                        nwg::modal_info_message(
                            &self.window,
                            "IPA Re-signer",
                            &format!("The IPA was re-signed.\n\n{}", path.display()),
                        );
                    }
                    Msg::Finished(Err(e)) => {
                        self.say(&format!("Error: {e}"));
                        self.progress.set_pos(0);
                        self.set_busy(false);
                        nwg::modal_error_message(&self.window, "IPA Re-signer", &e);
                    }
                }
            }
        }

        fn click(&self, h: nwg::ControlHandle) {
            use nwg::FileDialogAction::{Open, Save};
            const PROFILES: &str = "Provisioning profile(*.mobileprovision)|Any file(*.*)";
            let one = |v: Option<Vec<PathBuf>>| v.and_then(|v| v.into_iter().next());
            if h == self.start.handle {
                self.start();
            } else if h == self.open_folder.handle {
                if let Some(p) = &*self.last_output.borrow() {
                    let mut arg = std::ffi::OsString::from("/select,");
                    arg.push(p);
                    let _ = std::process::Command::new("explorer.exe").arg(arg).spawn();
                }
            } else if h == self.ipa.browse.handle {
                if let Some(p) = one(self.pick("Choose the IPA", "iOS app(*.ipa)|Any file(*.*)", Open)) {
                    self.picking.set(true);
                    self.ipa.input.set_text(&p.to_string_lossy());
                    self.picking.set(false);
                    self.ipa_chosen(&p);
                }
            } else if h == self.p12.browse.handle {
                if let Some(p) = one(self.pick("Choose the certificate", "Certificate(*.p12;*.pfx)|Any file(*.*)", Open)) {
                    self.p12.input.set_text(&p.to_string_lossy());
                }
            } else if h == self.profile.browse.handle {
                if let Some(p) = one(self.pick("Choose the provisioning profile", PROFILES, Open)) {
                    self.picking.set(true);
                    self.profile.input.set_text(&p.to_string_lossy());
                    self.picking.set(false);
                    self.profile_chosen(&p);
                }
            } else if h == self.extra.browse.handle {
                if let Some(v) = self.pick("Choose the profiles for the extensions", PROFILES, Open) {
                    let v: Vec<_> = v.iter().map(|p| p.to_string_lossy().into_owned()).collect();
                    self.extra.input.set_text(&v.join("; "));
                }
            } else if h == self.output.browse.handle {
                if let Some(mut p) = one(self.pick("Save the new IPA as", "iOS app(*.ipa)", Save)) {
                    if p.extension().is_none() {
                        p.set_extension("ipa");
                    }
                    self.output.input.set_text(&p.to_string_lossy());
                }
            }
        }
    }

    pub fn main() {
        nwg::init().expect("Windows UI could not start");
        let ui = Rc::new(build().expect("The window could not be created"));
        let weak = Rc::downgrade(&ui);
        let handler = nwg::full_bind_event_handler(&ui.window.handle, move |event, _data, handle| {
            let Some(ui) = weak.upgrade() else { return };
            match event {
                nwg::Event::OnButtonClick => ui.click(handle),
                nwg::Event::OnNotice => ui.drain(),
                // A path typed or pasted by hand gets the same treatment as a chosen one.
                nwg::Event::OnTextInput if !ui.picking.get() && handle == ui.ipa.input.handle => {
                    let p = PathBuf::from(ui.ipa.input.text().trim());
                    if p.is_file() && ui.output.input.text().is_empty() {
                        ui.ipa_chosen(&p);
                    }
                }
                nwg::Event::OnTextInput if !ui.picking.get() && handle == ui.profile.input.handle => ui.suggest_id(),
                nwg::Event::OnWindowClose if handle == ui.window.handle => nwg::stop_thread_dispatch(),
                _ => {}
            }
        });
        // Labels, the checkbox and the log default to grey; match the white window instead.
        let paint = nwg::bind_raw_event_handler(&ui.window.handle, 0x10001, |_, msg, _, _| {
            use winapi::um::{wingdi, winuser};
            (msg == winuser::WM_CTLCOLORSTATIC)
                .then(|| unsafe { wingdi::GetStockObject(wingdi::WHITE_BRUSH as i32) as isize })
        })
        .expect("The window could not be prepared");
        ui.window.set_visible(true);
        ui.ipa.input.set_focus();
        nwg::dispatch_thread_events();
        let _ = nwg::unbind_raw_event_handler(&paint);
        nwg::unbind_event_handler(&handler);
    }
}

#[cfg(windows)]
fn main() {
    app::main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("The window only runs on Windows. Use ipa-resigner-cli here.");
}

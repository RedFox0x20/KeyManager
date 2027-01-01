//! Smart cards and security keys.
//!
//! Devices are looked for only after a click.

use super::parts::{KeyList, Keys};
use super::{Page, Shared};
use crate::cards::{self, Movable, NOT_QUANTUM_SAFE, PRIMARY_MOVES, describe_security_key};
use crate::gui::card_pin::{PinField, TouchLight};
use crate::gui::dialogs::{Action, Dialogs};
use crate::gui::theme::Tone;
use crate::gui::widgets::{
    NewPassphrase, SecretInput, buttons, callout, card, columns, delete_buttons, description,
    field_width, item_title, labelled, loaded, page_header, primary_button, text_field, working,
};
use crate::gui::worker::Task;
use crate::messages::printable;
use crate::pgp_import::leftover_note;
use crate::{activity, dates};
use anyhow::Result;
use egui::{ComboBox, Grid, Ui};
use egui_phosphor::regular as icon;
use km_hardware::card::{
    CardAlgorithm, CardInfo, NewCardKey, OpenCard, Pin, PinKind, Slot, Touch, tries,
};
use km_hardware::fido::{FidoAlgorithm, NewFidoKey};
use km_pgp::store::{KeyEntry, KeyStore, SecretPart};
use km_platform::paths::Paths;
use km_ssh::store::check_new_name;
use std::fmt::Write as _;

const ASK_FOR_PIN: &str = "Ask for the PIN at each use";

struct FidoForm {
    name: String,
    comment: String,
    algorithm: FidoAlgorithm,
    resident: bool,
    verify_required: bool,
    without_touch: bool,
    application: String,
    user: String,
    passphrase: NewPassphrase,
}

impl FidoForm {
    fn new(keys: &Keys) -> Self {
        let taken = |name: &String| keys.ssh.iter().any(|key| key.name == *name);
        let others = (2..).map(|number| format!("id_ed25519_sk_{number}"));
        let mut names = std::iter::once("id_ed25519_sk".to_owned()).chain(others);
        Self {
            name: names.find(|name| !taken(name)).unwrap_or_default(),
            comment: String::new(),
            algorithm: FidoAlgorithm::Ed25519,
            resident: false,
            // As with ssh-keygen, a touch is enough unless the user wants more.
            verify_required: false,
            without_touch: false,
            application: "ssh:".to_owned(),
            user: String::new(),
            passphrase: NewPassphrase::default(),
        }
    }
}

/// What to do with the PINs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PinChange {
    User,
    Admin,
    Unblock,
}

impl PinChange {
    const ALL: [(Self, &str); 3] = [
        (Self::User, "Change the PIN"),
        (Self::Admin, "Change the admin PIN"),
        (Self::Unblock, "Set a new PIN with the admin PIN"),
    ];

    /// The PIN that has to be known.
    const fn current(self) -> PinKind {
        match self {
            Self::User => PinKind::User,
            Self::Admin | Self::Unblock => PinKind::Admin,
        }
    }
}

/// Keys with the parts that can go to a card.
type Choices = Vec<(KeyEntry, Vec<Movable>)>;

struct MoveForm {
    choices: Task<Result<Choices, String>>,
    chosen: usize,
    passphrase: SecretInput,
    keep: bool,
    replace: bool,
    has_backup: bool,
}

/// What the dialog about a card is for.
enum CardForm {
    Move(MoveForm),
    Generate {
        name: String,
        algorithm: CardAlgorithm,
        replace: bool,
        user: PinField,
    },
    Pins {
        change: PinChange,
        new: SecretInput,
        repeat: SecretInput,
    },
    Holder(String),
    Touch {
        slot: Slot,
        touch: Touch,
    },
    Reset(String),
}

enum Dialog {
    CreateFido(Box<FidoForm>),
    LoadFido(NewPassphrase),
    Card {
        info: CardInfo,
        form: CardForm,
        pin: PinField,
    },
}

#[derive(Default)]
pub struct Hardware {
    keys: KeyList,
    cards: Option<Task<Result<cards::Found, String>>>,
    dialogs: Dialogs<Dialog>,
    /// Whether the running work changes a card.
    on_card: bool,
    /// Whether that work has ended, so that the card has to be read again.
    reads_cards: bool,
    light: TouchLight,
    /// Whether to ask for a new key, once the names in use are known.
    is_requested: bool,
}

/// Runs work in the background and reports its errors in words.
fn run(ui: &Ui, work: impl FnOnce() -> Result<String> + Send + 'static) -> Action {
    Action::Run(Task::action(ui.ctx(), move || {
        work().map_err(|error| format!("{error:#}"))
    }))
}

impl Hardware {
    /// Reads everything again the next time the page is visible.
    pub fn refresh(&mut self) {
        self.keys.refresh();
        // The card may be gone, and nobody asked to look for it now.
        self.cards = None;
    }

    fn look_for_cards(&mut self, ui: &Ui) {
        self.cards = Some(Task::spawn(ui.ctx(), || {
            cards::list().map_err(|error| error.to_string())
        }));
    }

    /// Takes the results of work that has ended.
    pub fn collect(&mut self, shared: &mut Shared) {
        if self.dialogs.collect(&mut shared.notices) {
            self.keys.refresh();
            self.reads_cards |= std::mem::take(&mut self.on_card);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, shared: &mut Shared) {
        page_header(
            ui,
            "Hardware keys",
            "Keep secret keys on a security key or smart card, where nobody can copy them.",
        );
        if std::mem::take(&mut self.reads_cards) {
            self.look_for_cards(ui);
        }
        callout(ui, Tone::Warning, NOT_QUANTUM_SAFE);
        if self.dialogs.is_working() {
            ui.horizontal(|ui| {
                working(ui, "Working");
                self.light.show(ui);
            });
        }
        self.is_requested |= shared.take_request(Page::Hardware).is_some();
        let loaded = self.keys.show(ui, &shared.paths);
        if let Some(keys) = &loaded
            && !self.dialogs.is_working()
            && std::mem::take(&mut self.is_requested)
        {
            self.dialogs
                .open(Dialog::CreateFido(Box::new(FidoForm::new(keys))));
        }
        let is_loaded = loaded.is_some();
        let keys = loaded.unwrap_or_default();
        // The details of a card need the whole width.
        let has_card =
            matches!(&self.cards, Some(Task::Done(Ok(found))) if !found.cards.is_empty());
        let width = if has_card { f32::INFINITY } else { 380.0 };
        columns(ui, 2, width, |ui, part| {
            if part == 0 {
                card(ui, "SSH keys on security keys (FIDO2)", |ui| {
                    self.fido_card(ui, &keys, is_loaded);
                });
            } else {
                card(ui, "OpenPGP cards", |ui| {
                    self.cards_card(ui, &keys, shared);
                });
            }
        });
        self.dialog(ui, shared);
    }

    /// `is_loaded` tells whether `keys` are all keys, so that no name is suggested twice.
    fn fido_card(&mut self, ui: &mut Ui, keys: &Keys, is_loaded: bool) {
        let mut any = false;
        for key in &keys.ssh {
            let Some(device) = &key.security_key else {
                continue;
            };
            any = true;
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.y /= 3.0;
                item_title(ui, printable(&key.name));
                description(ui, describe_security_key(device));
            });
        }
        if !any && is_loaded {
            description(
                ui,
                "You have no SSH key that works with a security key yet.",
            );
        }
        ui.horizontal_wrapped(|ui| {
            let ready = !self.dialogs.is_working();
            let label = format!("{}  New SSH key", icon::PLUS);
            if primary_button(ui, label, ready && is_loaded) {
                self.dialogs
                    .open(Dialog::CreateFido(Box::new(FidoForm::new(keys))));
            }
            let load = egui::Button::new(format!("{}  Load from device", icon::DOWNLOAD_SIMPLE));
            if ui.add_enabled(ready, load).clicked() {
                self.dialogs
                    .open(Dialog::LoadFido(NewPassphrase::default()));
            }
        });
    }

    fn cards_card(&mut self, ui: &mut Ui, keys: &Keys, shared: &Shared) {
        let ready = !self.dialogs.is_working();
        if self.cards.is_none() {
            description(ui, "Plug in the card or security key first.");
        }
        let label = format!("{}  Look for cards", icon::MAGNIFYING_GLASS);
        if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
            self.look_for_cards(ui);
        }
        let Some(task) = &mut self.cards else {
            return;
        };
        task.poll();
        let found = match task {
            Task::Running(_) => {
                working(ui, "Looking for cards");
                return;
            }
            Task::Failed => Err("The cards could not be read.".to_owned()),
            Task::Done(result) => result.clone(),
        };
        match found {
            Err(problem) => {
                callout(ui, Tone::Warning, &problem);
            }
            Ok(cards::Found { cards, problems }) => {
                for problem in problems {
                    callout(ui, Tone::Warning, &problem);
                }
                for info in &cards {
                    ui.separator();
                    let title = format!("{}  {}", printable(&info.manufacturer), info.name());
                    item_title(ui, title);
                    card_details(ui, info, keys);
                    ui.add_enabled_ui(ready, |ui| self.card_actions(ui, info, &shared.paths));
                }
            }
        }
    }

    fn card_actions(&mut self, ui: &mut Ui, info: &CardInfo, paths: &Paths) {
        let mut form = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(format!("{}  Use with my keys", icon::LINK))
                .on_hover_text("Finds the stored public keys that belong to this card.")
                .clicked()
                && let Action::Run(work) = link_card(ui, info.clone(), paths)
            {
                self.dialogs.run(work);
                self.on_card = true;
            }
            if ui
                .button(format!("{}  Move a key here", icon::ARROW_SQUARE_IN))
                .clicked()
            {
                form = Some(CardForm::Move(MoveForm::new(ui, paths)));
            }
            if ui
                .button(format!("{}  New key on the card", icon::PLUS))
                .clicked()
            {
                form = Some(CardForm::Generate {
                    name: String::new(),
                    algorithm: CardAlgorithm::Curve25519,
                    replace: false,
                    user: PinField::default(),
                });
            }
            if ui.button(format!("{}  PINs", icon::PASSWORD)).clicked() {
                form = Some(CardForm::Pins {
                    change: PinChange::User,
                    new: SecretInput::default(),
                    repeat: SecretInput::default(),
                });
            }
            if ui
                .button(format!("{}  Holder", icon::IDENTIFICATION_CARD))
                .clicked()
            {
                form = Some(CardForm::Holder(info.holder.clone()));
            }
            if ui.button(format!("{}  Touch", icon::HAND_TAP)).clicked() {
                form = Some(CardForm::Touch {
                    slot: Slot::Signing,
                    touch: Touch::On,
                });
            }
            if ui
                .button(format!("{}  Factory reset", icon::TRASH))
                .clicked()
            {
                form = Some(CardForm::Reset(String::new()));
            }
        });
        if let Some(form) = form {
            self.dialogs.open(Dialog::Card {
                info: info.clone(),
                form,
                pin: PinField::default(),
            });
        }
    }

    fn dialog(&mut self, ui: &Ui, shared: &Shared) {
        let Self {
            dialogs,
            cards,
            light,
            ..
        } = self;
        let is_reading = matches!(cards, Some(Task::Running(_)));
        if let Some(Dialog::Card { info, .. }) = dialogs.current()
            && let Some(Task::Done(Ok(found))) = cards
            && let Some(now) = found.cards.iter().find(|card| card.id == info.id)
        {
            // A wrong PIN has used up a try.
            info.clone_from(now);
        }
        let mut on_card = false;
        let contents = |ui: &mut Ui, open: &mut Dialog| match open {
            Dialog::CreateFido(form) => create_fido(ui, form, &shared.paths),
            Dialog::LoadFido(passphrase) => load_fido(ui, passphrase, &shared.paths),
            Dialog::Card { info, form, pin } => {
                let fields = |ui: &mut Ui| card_dialog(ui, info, form, pin, &shared.paths, light);
                let action = ui.add_enabled_ui(!is_reading, fields).inner;
                on_card = matches!(action, Action::Run(_));
                action
            }
        };
        let progress = |ui: &mut Ui| light.show(ui);
        dialogs.show_with(ui.ctx(), "hardware-dialog", 460.0, contents, progress);
        self.on_card |= on_card;
    }
}

impl MoveForm {
    /// Looks in the background for the keys, because it reads their files.
    fn new(ui: &Ui, paths: &Paths) -> Self {
        let paths = paths.clone();
        Self {
            choices: Task::spawn(ui.ctx(), move || {
                movable_keys(&paths).map_err(|error| format!("{error:#}"))
            }),
            chosen: 0,
            passphrase: SecretInput::default(),
            keep: false,
            replace: false,
            has_backup: false,
        }
    }
}

fn movable_keys(paths: &Paths) -> Result<Choices> {
    let store = KeyStore::new(paths.openpgp());
    let mut choices = Vec::new();
    let keys = store.list()?.keys;
    for key in keys.into_iter().filter(|key| key.info.version == 4) {
        let parts = cards::movable(&store, &key)?;
        if !parts.is_empty() {
            choices.push((key, parts));
        }
    }
    Ok(choices)
}

fn card_details(ui: &mut Ui, info: &CardInfo, keys: &Keys) {
    // Leaves space for the names. Fingerprints have no place to break.
    let width = (ui.available_width() - 130.0).max(100.0);
    Grid::new(("card-details", info.id))
        .num_columns(2)
        .spacing([20.0, 8.0])
        .min_row_height(0.0)
        .max_col_width(width)
        .show(ui, |ui| {
            let mut line = |title: &str, value: &str| {
                description(ui, title);
                ui.add(egui::Label::new(value).wrap());
                ui.end_row();
            };
            let holder = if info.holder.is_empty() {
                "not set".to_owned()
            } else {
                printable(&info.holder)
            };
            line("Holder", &holder);
            line("Version", &info.version);
            line("PIN", &tries(info.user_tries));
            line("Admin PIN", &tries(info.admin_tries));
            for slot in &info.slots {
                let title = match slot.slot {
                    Slot::Signing => "Signing",
                    Slot::Decryption => "Decryption",
                    Slot::Authentication => "Authentication",
                };
                let Some(part) = &slot.fingerprint else {
                    line(title, "empty");
                    continue;
                };
                let mut text = slot.algorithm.clone();
                // Writing to a string cannot fail, so the results do not matter.
                if let Some(created) = slot.created {
                    let _ = write!(text, ", created {}", dates::format(created));
                }
                if let Some(touch) = slot.touch {
                    let _ = write!(text, ", {touch}");
                }
                let owner = cards::owner(&keys.pgp, part).map_or_else(
                    || "Its public key is not stored here.".to_owned(),
                    |key| format!("Belongs to {}", printable(key.info.name())),
                );
                line(title, &format!("{text}\n{part}\n{owner}"));
            }
        });
}

fn link_card(ui: &Ui, info: CardInfo, paths: &Paths) -> Action {
    let paths = paths.clone();
    run(ui, move || Ok(cards::link(&paths, &info)?.join(" ")))
}

fn create_fido(ui: &mut Ui, form: &mut FidoForm, paths: &Paths) -> Action {
    ui.heading("New SSH key on a security key");
    text_field(ui, "File name", &mut form.name, "id_ed25519_sk");
    text_field(
        ui,
        "Comment",
        &mut form.comment,
        "For example your email address",
    );
    // A choice is as high as a button already.
    let gap = ui.spacing().item_spacing.y;
    ui.spacing_mut().item_spacing.y = gap / 3.0;
    ui.horizontal(|ui| {
        ui.radio_value(&mut form.algorithm, FidoAlgorithm::Ed25519, "Ed25519");
        ui.radio_value(
            &mut form.algorithm,
            FidoAlgorithm::Ecdsa,
            "ECDSA P-256, for older devices",
        );
    });
    ui.checkbox(&mut form.verify_required, ASK_FOR_PIN);
    ui.checkbox(
        &mut form.resident,
        "Store it on the device too, to load it on other computers",
    );
    ui.checkbox(&mut form.without_touch, "Sign without a touch");
    ui.spacing_mut().item_spacing.y = gap;
    if form.without_touch {
        let text = "Any program on this computer can then use the key while it is plugged in, and \
                    most servers refuse it.";
        callout(ui, Tone::Warning, text);
    }
    egui::CollapsingHeader::new("More").show(ui, |ui| {
        text_field(ui, "Application", &mut form.application, "ssh:");
        text_field(ui, "User", &mut form.user, "Tells keys on one device apart");
    });
    description(
        ui,
        "The file is useless without the device. A passphrase protects it further.",
    );
    form.passphrase.show(ui);
    let given = |text: &str| Some(text.trim().to_owned()).filter(|text| !text.is_empty());
    let new = NewFidoKey {
        name: form.name.clone(),
        comment: form.comment.clone(),
        algorithm: form.algorithm,
        application: given(&form.application),
        user: given(&form.user),
        resident: form.resident,
        verify_required: form.verify_required,
        touch_required: !form.without_touch,
    };
    let problem = check_new_name(&form.name)
        .map_err(|error| error.to_string())
        .and_then(|()| new.check().map_err(|error| error.to_string()))
        .err()
        .or_else(|| form.passphrase.problem().map(ToOwned::to_owned));
    if let Some(problem) = &problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match buttons(ui, "Create key", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, passphrase) = (paths.clone(), form.passphrase.take());
            run(ui, move || {
                let program = cards::security_keys(cards::window_prompts()?)?;
                let without = format!("remove the check mark at \"{ASK_FOR_PIN}\"");
                let key = cards::create_fido(&paths, &program, &new, passphrase.as_ref())
                    .map_err(|error| cards::explain_pin(error, &new, &without))?;
                Ok(format!("Created {}.", key.name))
            })
        }
        _ => Action::None,
    }
}

fn load_fido(ui: &mut Ui, passphrase: &mut NewPassphrase, paths: &Paths) -> Action {
    ui.heading("Load SSH keys from a security key");
    description(
        ui,
        "Copies the keys that were stored on the device into your .ssh folder. You need the PIN of \
         the device.",
    );
    passphrase.show(ui);
    let problem = passphrase.problem();
    if let Some(problem) = problem
        && ui.is_enabled()
    {
        description(ui, problem);
    }
    match buttons(ui, "Load keys", problem.is_none()) {
        (true, _) => Action::Close,
        (_, true) => {
            let (paths, passphrase) = (paths.clone(), passphrase.take());
            run(ui, move || {
                let program = cards::security_keys(cards::window_prompts()?)?;
                let loaded = cards::load_fido(&paths, &program, passphrase.as_ref())?;
                let new: Vec<_> = loaded.iter().filter(|key| key.new).collect();
                if new.is_empty() {
                    return Ok("All keys of the device are here already.".to_owned());
                }
                let names: Vec<_> = new.iter().map(|key| key.key.name.as_str()).collect();
                Ok(format!("Loaded {}.", names.join(", ")))
            })
        }
        _ => Action::None,
    }
}

/// Runs work with an open card.
fn with_card(
    ui: &Ui,
    info: &CardInfo,
    work: impl FnOnce(OpenCard) -> Result<String> + Send + 'static,
) -> Action {
    let name = info.name();
    run(ui, move || {
        work(OpenCard::open(&*cards::source()?, Some(&name))?)
    })
}

/// Tells the agent that the card has another PIN now, and adds to the message what the user
/// has to do if that did not work.
fn with_new_pin(paths: &Paths, card: &str, message: &str) -> String {
    match cards::forget_pin(paths, card) {
        Some(problem) => format!("{message} {problem}"),
        None => message.to_owned(),
    }
}

/// Adds to the message where to tell GnuPG about a new key, if it uses our agent.
fn with_gnupg_news(paths: &Paths, key: &KeyEntry, message: String) -> String {
    #[cfg(unix)]
    if crate::gnupg_setup::news_note(paths, key).is_some() {
        return format!(
            "{message} GnuPG does not know about it yet: choose Copy new keys on the page Agent."
        );
    }
    #[cfg(not(unix))]
    let _ = (paths, key);
    message
}

/// Changes the card itself, and records that under its name.
fn change_card(
    ui: &Ui,
    info: &CardInfo,
    action: &'static str,
    paths: &Paths,
    work: impl FnOnce(OpenCard) -> Result<String> + Send + 'static,
) -> Action {
    let (name, paths) = (info.name(), paths.clone());
    with_card(ui, info, move |card| {
        let message = work(card)?;
        activity::record(&paths, action, &name);
        Ok(message)
    })
}

fn card_dialog(
    ui: &mut Ui,
    info: &CardInfo,
    form: &mut CardForm,
    pin: &mut PinField,
    paths: &Paths,
    light: &TouchLight,
) -> Action {
    match form {
        CardForm::Move(form) => move_key(ui, info, form, pin, paths),
        CardForm::Generate {
            name,
            algorithm,
            replace,
            user,
        } => {
            let fields = (name, algorithm, replace, user, pin);
            generate(ui, info, fields, paths, light)
        }
        CardForm::Pins {
            change,
            new,
            repeat,
        } => change_pin(ui, info, change, [new, repeat], pin, paths),
        CardForm::Holder(name) => {
            ui.heading("Name on the card");
            text_field(ui, "Holder", name, "Your name");
            let ready = pin.show(ui, info, PinKind::Admin);
            match buttons(ui, "Save", ready) {
                (true, _) => Action::Close,
                (_, true) => {
                    let (name, admin) = (name.clone(), pin.take());
                    change_card(
                        ui,
                        info,
                        "Set the name on a card",
                        paths,
                        move |mut card| {
                            card.set_holder(&admin, &name)?;
                            Ok("The name is on the card.".to_owned())
                        },
                    )
                }
                _ => Action::None,
            }
        }
        CardForm::Touch { slot, touch } => set_touch(ui, info, slot, touch, pin, paths),
        CardForm::Reset(typed) => reset(ui, info, typed, paths),
    }
}

fn set_touch(
    ui: &mut Ui,
    info: &CardInfo,
    slot: &mut Slot,
    touch: &mut Touch,
    pin: &mut PinField,
    paths: &Paths,
) -> Action {
    ui.heading("Touch");
    description(
        ui,
        "With a touch, a program cannot use the key without you noticing.",
    );
    choose(
        ui,
        "Key",
        slot,
        &Slot::ALL.map(|slot| (slot, slot.to_string())),
    );
    let settings = Touch::ALL.map(|touch| (touch, touch.to_string()));
    choose(ui, "Setting", touch, &settings);
    if touch.is_final() {
        let text = "This cannot be changed again without a new key or a factory reset.";
        callout(ui, Tone::Warning, text);
    }
    let ready = pin.show(ui, info, PinKind::Admin);
    match buttons(ui, "Save", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let (slot, touch, admin) = (*slot, *touch, pin.take());
            let action = "Changed the touch policy";
            change_card(ui, info, action, paths, move |mut card| {
                card.set_touch(&admin, slot, touch)?;
                Ok(format!("Touch for the {slot} key: {touch}."))
            })
        }
        _ => Action::None,
    }
}

fn choose<T: Copy + PartialEq>(ui: &mut Ui, label: &str, value: &mut T, all: &[(T, String)]) {
    let current = all.iter().find(|(choice, _)| choice == value);
    let current = current.map_or("", |(_, name)| name);
    labelled(ui, label, |ui| {
        ComboBox::from_id_salt(label)
            .selected_text(current)
            .width(field_width(ui))
            .show_ui(ui, |ui| {
                for (choice, name) in all {
                    ui.selectable_value(value, *choice, name);
                }
            })
            .response
    });
}

fn reset(ui: &mut Ui, info: &CardInfo, typed: &mut String, paths: &Paths) -> Action {
    ui.heading("Factory reset");
    callout(
        ui,
        Tone::Error,
        "This deletes all keys on the card permanently and sets the default PINs. Messages for \
         these keys stay unreadable unless you have a backup.",
    );
    let name = info.name();
    ui.label(format!("Serial number: {name}"));
    text_field(ui, "Type the serial number to confirm", typed, "");
    let serial = typed.trim().to_owned();
    match delete_buttons(ui, "Delete everything", serial.eq_ignore_ascii_case(&name)) {
        (true, _) => Action::Close,
        (_, true) => {
            let agent = paths.clone();
            change_card(ui, info, "Reset a card", paths, move |card| {
                card.factory_reset(&serial)?;
                let text = "The card is empty. The PIN is 123456 and the admin PIN is 12345678. \
                            Change both.";
                Ok(with_new_pin(&agent, &name, text))
            })
        }
        _ => Action::None,
    }
}

fn change_pin(
    ui: &mut Ui,
    info: &CardInfo,
    change: &mut PinChange,
    [new, repeat]: [&mut SecretInput; 2],
    pin: &mut PinField,
    paths: &Paths,
) -> Action {
    ui.heading("PINs of the card");
    for (choice, label) in PinChange::ALL {
        if ui.radio_value(change, choice, label).changed() {
            // It was meant for the other PIN and would waste a try.
            *pin = PinField::default();
        }
    }
    ui.add_space(4.0);
    let ready = pin.show(ui, info, change.current());
    new.show(ui, "New PIN");
    repeat.show(ui, "Repeat the new PIN");
    description(
        ui,
        "The PIN has at least 6 characters, the admin PIN at least 8.",
    );
    let is_repeated = new.matches(repeat);
    if !is_repeated && !repeat.is_empty() && ui.is_enabled() {
        description(ui, "The new PINs do not match.");
    }
    let ready = ready && !new.is_empty() && is_repeated;
    match buttons(ui, "Change", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let (change, old, new) = (*change, pin.take(), new.take());
            *repeat = SecretInput::default();
            let (agent, name) = (paths.clone(), info.name());
            change_card(ui, info, "Changed a PIN", paths, move |mut card| {
                let kind = match change {
                    PinChange::User => PinKind::User,
                    PinChange::Admin => PinKind::Admin,
                    PinChange::Unblock => {
                        card.unblock(&old, &new)?;
                        return Ok(with_new_pin(&agent, &name, "The card has a new PIN."));
                    }
                };
                card.change_pin(kind, &old, &new)?;
                let text = format!("The {kind} was changed.");
                Ok(match kind {
                    PinKind::User => with_new_pin(&agent, &name, &text),
                    // The agent never has this one.
                    PinKind::Admin => text,
                })
            })
        }
        _ => Action::None,
    }
}

/// Asks before keys on the card are overwritten. Returns whether that is
/// allowed or not needed.
fn allow_replacing(ui: &mut Ui, info: &CardInfo, slots: &[Slot], replace: &mut bool) -> bool {
    let used = |slot: &Slot| info.slot(*slot).is_some_and(|s| s.fingerprint.is_some());
    if !slots.iter().any(used) {
        return true;
    }
    ui.checkbox(replace, "Overwrite the keys on the card permanently");
    *replace
}

fn generate(
    ui: &mut Ui,
    info: &CardInfo,
    (name, algorithm, replace, user, admin): (
        &mut String,
        &mut CardAlgorithm,
        &mut bool,
        &mut PinField,
        &mut PinField,
    ),
    paths: &Paths,
    light: &TouchLight,
) -> Action {
    ui.heading("New OpenPGP key on the card");
    let text = "The key never leaves the card. Nobody can copy it, and it is lost with the card.";
    callout(ui, Tone::Warning, text);
    let hint = "Alice <alice@example.org>";
    text_field(ui, "Name and email address", name, hint);
    let algorithms = CardAlgorithm::ALL.map(|algorithm| (algorithm, algorithm.to_string()));
    choose(ui, "Algorithm", algorithm, &algorithms);
    let mut ready = allow_replacing(ui, info, &Slot::ALL, replace);
    ready &= user.show(ui, info, PinKind::User);
    ready &= admin.show(ui, info, PinKind::Admin);
    ready &= !name.trim().is_empty();
    match buttons(ui, "Create key", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let new = NewCardKey {
                user_id: name.trim().to_owned(),
                algorithm: *algorithm,
                replace: *replace,
            };
            let (user, admin): (Pin, Pin) = (user.take(), admin.take());
            let touch_now = light.signal(ui.ctx());
            let paths = paths.clone();
            with_card(ui, info, move |mut card| {
                let key = cards::generate(&paths, &mut card, &admin, &user, &new, &touch_now)?;
                let text = format!(
                    "Created the key of {} on the card.",
                    printable(key.info.name())
                );
                Ok(with_gnupg_news(&paths, &key, text))
            })
        }
        _ => Action::None,
    }
}

fn move_key(
    ui: &mut Ui,
    info: &CardInfo,
    form: &mut MoveForm,
    pin: &mut PinField,
    paths: &Paths,
) -> Action {
    ui.heading("Move a key to the card");
    let choices = loaded(ui, &mut form.choices, "Your keys could not be read.");
    let Some(choices) = choices.filter(|choices| !choices.is_empty()) else {
        if matches!(&form.choices, Task::Done(Ok(_))) {
            ui.label(
                "You have no key that can move. Cards take only keys in the older OpenPGP format, \
                 with the secret stored here.",
            );
        }
        ui.add_space(8.0);
        return if ui.button("Close").clicked() {
            Action::Close
        } else {
            Action::None
        };
    };
    let label = |(key, _): &(KeyEntry, Vec<Movable>)| {
        let id = &key.info.fingerprint;
        format!(
            "{} ({})",
            printable(key.info.name()),
            &id[..id.len().min(8)]
        )
    };
    let names = choices.iter().map(label).enumerate();
    let before = form.chosen;
    choose(ui, "Key", &mut form.chosen, &names.collect::<Vec<_>>());
    if form.chosen != before {
        // They were meant for the other key.
        form.passphrase = SecretInput::default();
        form.has_backup = false;
        form.replace = false;
    }
    let Some((key, parts)) = choices.get(form.chosen) else {
        return Action::Close;
    };
    let slots: Vec<_> = parts.iter().map(|part| part.slot).collect();
    let purposes: Vec<_> = slots.iter().map(ToString::to_string).collect();
    ui.label(format!("Moves the parts for {}.", purposes.join(" and ")));
    let locked = key.secret == SecretPart::Encrypted;
    if locked {
        form.passphrase.show(ui, "Passphrase of the key");
    }
    ui.checkbox(&mut form.keep, "Leave the secret key on this computer too");
    if !form.keep {
        if parts.iter().any(|part| part.is_primary) {
            callout(ui, Tone::Warning, PRIMARY_MOVES);
        }
        ui.checkbox(
            &mut form.has_backup,
            "I have a backup, or accept that the key is lost with the card",
        );
    }
    let mut ready = allow_replacing(ui, info, &slots, &mut form.replace);
    ready &= pin.show(ui, info, PinKind::Admin);
    ready &= form.keep || form.has_backup;
    ready &= !(locked && form.passphrase.is_empty());
    match buttons(ui, "Move to the card", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let (key, parts) = (key.clone(), parts.clone());
            let passphrase = locked.then(|| form.passphrase.take());
            let (keep, replace, admin) = (form.keep, form.replace, pin.take());
            let (paths, before) = (paths.clone(), info.clone());
            with_card(ui, info, move |mut card| {
                let request = cards::Move {
                    key: &key,
                    parts: &parts,
                    passphrase: passphrase.as_ref(),
                    keep,
                    replace,
                };
                cards::move_to_card(&paths, &mut card, &before, &admin, &request)?;
                let mut text = format!("The card has the key of {}.", printable(key.info.name()));
                let store = KeyStore::new(paths.openpgp());
                if !keep && let Some(note) = leftover_note(&store, &key.info.fingerprint) {
                    text = format!("{text} {note}");
                }
                Ok(text)
            })
        }
        _ => Action::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::pages::testing::{open, wait};
    use egui_kittest::kittest::Queryable;

    fn card() -> CardInfo {
        CardInfo {
            id: [0; 16],
            manufacturer: "Test".to_owned(),
            version: "3.4".to_owned(),
            holder: String::new(),
            url: String::new(),
            slots: Vec::new(),
            user_tries: 3,
            admin_tries: 3,
            signatures: None,
        }
    }

    #[test]
    fn request_for_a_new_key_waits_for_the_work_on_the_page() {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = open(Page::Hardware, Paths::below(dir.path()));
        let (finish, finished) = std::sync::mpsc::channel::<()>();
        let work = Task::spawn(&harness.ctx, move || {
            finished.recv().map_err(|error| error.to_string())?;
            Ok("Done.".to_owned())
        });
        let pages = harness.state_mut();
        pages.hardware.dialogs.run(work);
        let intent = crate::gui::commands::Intent::NewHardwareKey;
        pages.shared.start(intent, None);
        harness.run_steps(5);
        let is_open = |harness: &mut egui_kittest::Harness<'_, crate::gui::pages::Pages>| {
            let dialog = harness.state_mut().hardware.dialogs.current();
            matches!(dialog, Some(Dialog::CreateFido(_)))
        };
        assert!(!is_open(&mut harness));
        finish.send(()).unwrap();
        wait(&mut harness, |h| h.query_by_label("Done.").is_some());
        wait(&mut harness, |h| h.query_by_label("Cancel").is_some());
        assert!(is_open(&mut harness));
    }

    #[test]
    fn dialog_says_that_no_key_can_move() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let mut harness = open(Page::Hardware, paths);
        let choices = Task::spawn(&harness.ctx, || Ok(Vec::new()));
        harness.state_mut().hardware.dialogs.open(Dialog::Card {
            info: card(),
            form: CardForm::Move(MoveForm {
                choices,
                chosen: 0,
                passphrase: SecretInput::default(),
                keep: false,
                replace: false,
                has_backup: false,
            }),
            pin: PinField::default(),
        });
        wait(&mut harness, |h| {
            h.query_by_label_contains("You have no key that can move")
                .is_some()
        });
        harness.get_by_label("Close").click();
        harness.run_steps(3);
        assert!(harness.query_by_label("Move a key to the card").is_none());
    }

    #[test]
    fn choices_for_one_key_do_not_count_for_another() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let store = KeyStore::new(paths.openpgp());
        let profile = km_core::algorithm::PgpProfile::GnupgCompatible;
        for name in ["Anna", "Ben"] {
            store.generate(profile, name, None, None).unwrap();
        }
        let form = MoveForm {
            choices: Task::Done(Ok(movable_keys(&paths).unwrap())),
            chosen: 0,
            passphrase: SecretInput::typed("secret"),
            keep: false,
            replace: true,
            has_backup: true,
        };
        let mut harness = egui_kittest::Harness::builder()
            .with_size([600.0, 900.0])
            .with_context_setup(crate::gui::theme::install_fonts)
            .build_ui_state(
                move |ui, (form, pin): &mut (MoveForm, PinField)| {
                    move_key(ui, &card(), form, pin, &paths);
                },
                (form, PinField::default()),
            );
        harness.run_steps(3);
        assert!(harness.state().0.has_backup);
        harness.get_by_role(egui::Role::ComboBox).click();
        harness.run_steps(3);
        let Task::Done(Ok(choices)) = &harness.state().0.choices else {
            panic!("the keys are gone");
        };
        let other = format!("{} (", choices[1].0.info.name());
        let entries = harness.query_all_by_label_contains(&other);
        entries.last().unwrap().click();
        harness.run_steps(3);
        let form = &harness.state().0;
        assert_eq!(form.chosen, 1);
        assert!(form.passphrase.is_empty());
        assert!(!form.has_backup && !form.replace);
    }

    #[cfg(unix)]
    #[test]
    fn new_pin_reaches_the_agent_or_the_user_learns_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let name = card().name();
        // No agent runs, so it cannot have the old PIN.
        assert_eq!(with_new_pin(&paths, &name, "Changed."), "Changed.");
        let socket = paths.agent_socket();
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        // An agent that does not answer.
        let agent = std::thread::spawn(move || drop(listener.accept()));
        let text = with_new_pin(&paths, &name, "Changed.");
        agent.join().unwrap();
        assert!(text.contains("may still use the old PIN"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn new_key_on_a_card_tells_what_gnupg_needs() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::below(dir.path());
        let profile = km_core::algorithm::PgpProfile::GnupgCompatible;
        let key = KeyStore::new(paths.openpgp())
            .generate(profile, "Me", None, None)
            .unwrap();
        let news = || with_gnupg_news(&paths, &key, "Created.".to_owned());
        assert_eq!(news(), "Created.");
        crate::gnupg_setup::set(&paths, true).unwrap();
        assert!(news().contains("Copy new keys"));
    }
}

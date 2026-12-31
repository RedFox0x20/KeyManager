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
    field_width, item_title, labelled, page_header, primary_button, text_field,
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

struct MoveForm {
    /// Keys with parts that can go to the card.
    choices: Vec<(KeyEntry, Vec<Movable>)>,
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
                ui.spinner();
                self.light.show(ui);
            });
        }
        self.is_requested |= shared.take_request(Page::Hardware).is_some();
        let loaded = self.keys.show(ui, &shared.paths);
        if let Some(keys) = &loaded
            && std::mem::take(&mut self.is_requested)
            && !self.dialogs.is_working()
        {
            self.dialogs
                .open(Dialog::CreateFido(Box::new(FidoForm::new(keys))));
        }
        let keys = loaded.unwrap_or_default();
        // The details of a card need the whole width.
        let has_card =
            matches!(&self.cards, Some(Task::Done(Ok(found))) if !found.cards.is_empty());
        let width = if has_card { f32::INFINITY } else { 380.0 };
        columns(ui, 2, width, |ui, part| {
            if part == 0 {
                card(ui, "SSH keys on security keys (FIDO2)", |ui| {
                    self.fido_card(ui, &keys);
                });
            } else {
                card(ui, "OpenPGP cards", |ui| {
                    self.cards_card(ui, &keys, shared);
                });
            }
        });
        self.dialog(ui, shared);
    }

    fn fido_card(&mut self, ui: &mut Ui, keys: &Keys) {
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
        if !any {
            description(
                ui,
                "You have no SSH key that works with a security key yet.",
            );
        }
        ui.horizontal_wrapped(|ui| {
            let ready = !self.dialogs.is_working();
            if primary_button(ui, format!("{}  New SSH key", icon::PLUS), ready) {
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

    fn cards_card(&mut self, ui: &mut Ui, keys: &Keys, shared: &mut Shared) {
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
                ui.spinner();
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
                    ui.add_enabled_ui(ready, |ui| self.card_actions(ui, info, keys, shared));
                }
            }
        }
    }

    fn card_actions(&mut self, ui: &mut Ui, info: &CardInfo, keys: &Keys, shared: &mut Shared) {
        let mut form = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(format!("{}  Use with my keys", icon::LINK))
                .on_hover_text("Finds the stored public keys that belong to this card.")
                .clicked()
                && let Action::Run(work) = link_card(ui, info.clone(), &shared.paths)
            {
                self.dialogs.run(work);
                self.on_card = true;
            }
            if ui
                .button(format!("{}  Move a key here", icon::ARROW_SQUARE_IN))
                .clicked()
            {
                match movable_keys(keys, &shared.paths) {
                    Ok(choices) if choices.is_empty() => shared.notices.error(
                        "You have no key that can move. Cards take only keys in the older \
                         OpenPGP format, with the secret stored here.",
                    ),
                    Ok(choices) => {
                        form = Some(CardForm::Move(MoveForm {
                            choices,
                            chosen: 0,
                            passphrase: SecretInput::default(),
                            keep: false,
                            replace: false,
                            has_backup: false,
                        }));
                    }
                    Err(error) => shared.notices.error(format!("{error:#}")),
                }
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

fn movable_keys(keys: &Keys, paths: &Paths) -> Result<Vec<(KeyEntry, Vec<Movable>)>> {
    let store = KeyStore::new(paths.openpgp());
    let mut choices = Vec::new();
    for key in keys.pgp.iter().filter(|key| key.info.version == 4) {
        let parts = cards::movable(&store, key)?;
        if !parts.is_empty() {
            choices.push((key.clone(), parts));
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
        (_, true) => change_card(ui, info, "Reset a card", paths, move |card| {
            card.factory_reset(&serial)?;
            Ok(
                "The card is empty. The PIN is 123456 and the admin PIN is 12345678. Change both."
                    .to_owned(),
            )
        }),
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
    let ready = ready && !new.is_empty() && new.matches(repeat);
    match buttons(ui, "Change", ready) {
        (true, _) => Action::Close,
        (_, true) => {
            let (change, old, new) = (*change, pin.take(), new.take());
            *repeat = SecretInput::default();
            change_card(ui, info, "Changed a PIN", paths, move |mut card| {
                let kind = match change {
                    PinChange::User => PinKind::User,
                    PinChange::Admin => PinKind::Admin,
                    PinChange::Unblock => {
                        card.unblock(&old, &new)?;
                        return Ok("The card has a new PIN.".to_owned());
                    }
                };
                card.change_pin(kind, &old, &new)?;
                Ok(format!("The {kind} was changed."))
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
                Ok(format!(
                    "Created the key of {} on the card.",
                    printable(key.info.name())
                ))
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
    let label = |(key, _): &(KeyEntry, Vec<Movable>)| {
        let id = &key.info.fingerprint;
        format!(
            "{} ({})",
            printable(key.info.name()),
            &id[..id.len().min(8)]
        )
    };
    let names = form.choices.iter().map(label).enumerate();
    choose(ui, "Key", &mut form.chosen, &names.collect::<Vec<_>>());
    let Some((key, parts)) = form.choices.get(form.chosen) else {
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

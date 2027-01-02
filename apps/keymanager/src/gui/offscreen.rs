//! Draws the interface into an image file, for checking changes to it.
//!
//! Only compiled with the `offscreen` feature, which release builds leave out.
//! Nothing here opens a window: the triangles from egui are drawn in software,
//! and clicks and keys are events inside this process.

mod raster;

use super::app::App;
use super::prompt::Dialog;
use super::{has_display, theme};
use crate::prompt::Prompt;
use anyhow::{Context as _, Result, bail, ensure};
use egui::accesskit::{Action, ActionRequest, Node, NodeId, Role, TreeId};
use egui::epaint::ClippedShape;
use egui::{Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, Vec2, pos2};
use km_core::settings::Settings;
use km_platform::paths::Paths;
use raster::Canvas;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long to wait for background work before giving up. On a busy computer, writing
/// a few files safely can take many seconds.
const PATIENCE: Duration = Duration::from_secs(60);

/// Size of the main window in pictures.
const MAIN_WINDOW: Vec2 = Vec2::new(1180.0, 760.0);

#[derive(Debug, clap::Args)]
pub struct Options {
    /// Draw the window into this PNG file instead of opening it
    #[arg(long, value_name = "FILE", group = "offscreen")]
    render: Option<PathBuf>,
    /// Do the steps without a window and without drawing a picture
    #[arg(long, group = "offscreen")]
    only_steps: bool,
    /// Action before drawing: `click:LABEL`, `type:TEXT`, `key:Ctrl+K` or `drop:FILE`
    #[arg(long = "step", value_name = "ACTION", requires = "offscreen")]
    steps: Vec<Step>,
    /// Width and height of the window, if not the usual ones
    #[arg(long, value_name = "WxH", value_parser = parse_size)]
    size: Option<Vec2>,
}

/// Something that fills the window.
pub trait View {
    fn draw(&mut self, ui: &mut egui::Ui);
}

impl Options {
    /// Works without a window if that was requested, and tells whether it did.
    pub fn run(&self, paths: &Paths) -> Result<bool> {
        self.draw(paths, |settings| {
            let mut app = App::new(paths.clone(), settings, None, None);
            app.forbid_windows();
            (Box::new(app), MAIN_WINDOW)
        })
    }

    /// Does the same with the window that asks the user a question.
    pub fn run_prompt(&self, paths: &Paths, prompt: &Prompt) -> Result<bool> {
        self.draw(paths, |settings| {
            let size = Dialog::size(prompt, &settings.appearance);
            let dialog = Dialog::new(prompt.clone(), settings.appearance);
            (Box::new(dialog), size)
        })
    }

    /// Draws a view, which comes with its usual size.
    fn draw(
        &self,
        paths: &Paths,
        view: impl FnOnce(Settings) -> (Box<dyn View>, Vec2),
    ) -> Result<bool> {
        if self.render.is_none() && !self.only_steps {
            return Ok(false);
        }
        check_isolation(paths)?;
        crate::cards::forbid_devices();
        let settings = Settings::load(paths)?;
        let (view, usual_size) = view(settings);
        let mut window = Window::new(view, self.size.unwrap_or(usual_size))?;
        for step in &self.steps {
            window
                .perform(step)
                .with_context(|| format!("step {step:?}"))?;
        }
        // Slow in builds for developers, so tests leave it out.
        if let Some(file) = &self.render {
            window.save(file)?;
        }
        Ok(true)
    }
}

#[derive(Debug, Clone)]
enum Step {
    Click(String),
    Type(String),
    Press(Modifiers, Key),
    Drop(PathBuf),
}

impl FromStr for Step {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text.split_once(':') {
            Some(("click", label)) => Ok(Self::Click(label.to_owned())),
            Some(("type", text)) => Ok(Self::Type(text.to_owned())),
            Some(("key", keys)) => parse_keys(keys).ok_or_else(|| format!("unknown key `{keys}`")),
            Some(("drop", path)) => Ok(Self::Drop(path.into())),
            _ => Err("expected `click:`, `type:`, `key:` or `drop:`".to_owned()),
        }
    }
}

fn parse_keys(text: &str) -> Option<Step> {
    let mut parts: Vec<_> = text.split('+').collect();
    let key = Key::from_name(parts.pop()?)?;
    let mut modifiers = Modifiers::NONE;
    for part in parts {
        modifiers |= match part {
            "Ctrl" => Modifiers::COMMAND | Modifiers::CTRL,
            "Alt" => Modifiers::ALT,
            "Shift" => Modifiers::SHIFT,
            _ => return None,
        };
    }
    Some(Step::Press(modifiers, key))
}

/// A file as if it had been dropped on the window.
#[derive(Debug)]
struct DroppedFile(PathBuf);

impl egui::DroppedFile for DroppedFile {
    fn path(&self) -> &Path {
        &self.0
    }

    fn bytes(&self) -> Result<Vec<u8>, String> {
        std::fs::read(&self.0).map_err(|error| error.to_string())
    }
}

fn parse_size(text: &str) -> Result<Vec2, String> {
    let parse = |part: &str| part.parse::<u16>().ok().filter(|n| (1..=8192).contains(n));
    text.split_once('x')
        .and_then(|(width, height)| Some((parse(width)?, parse(height)?)))
        .map(|(width, height)| Vec2::new(width.into(), height.into()))
        .ok_or_else(|| "expected a size such as 1180x760".to_owned())
}

/// Makes sure that a run cannot reach the user's desktop, keys or agent.
fn check_isolation(paths: &Paths) -> Result<()> {
    ensure!(
        paths.is_relocated(),
        "set KEYMANAGER_HOME to a directory with sample data"
    );
    // Programs such as `ssh` open a password window when they find a display.
    ensure!(
        !has_display(),
        "unset DISPLAY, WAYLAND_DISPLAY and WAYLAND_SOCKET"
    );
    let agent = std::env::var_os("SSH_AUTH_SOCK").filter(|socket| !socket.is_empty());
    let home = std::env::var_os("KEYMANAGER_HOME").unwrap_or_default();
    if let Some(agent) = agent {
        ensure!(
            Path::new(&agent).starts_with(home),
            "unset SSH_AUTH_SOCK, or use an agent with its socket in KEYMANAGER_HOME"
        );
    }
    Ok(())
}

/// The application without a window.
struct Window {
    ctx: egui::Context,
    view: Box<dyn View>,
    size: Vec2,
    start: Instant,
    canvas: Canvas,
    /// The latest frame. Only the last one is drawn, which is slow.
    shapes: Vec<ClippedShape>,
    /// What screen readers would see, which is used to find widgets.
    nodes: HashMap<NodeId, Node>,
}

impl Window {
    fn new(view: Box<dyn View>, size: Vec2) -> Result<Self> {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        theme::install_fonts(&ctx);
        let mut window = Self {
            ctx,
            view,
            size,
            start: Instant::now(),
            canvas: Canvas::new(size),
            shapes: Vec::new(),
            nodes: HashMap::new(),
        };
        window.settle()?;
        Ok(window)
    }

    fn save(mut self, file: &Path) -> Result<()> {
        let primitives = self.ctx.tessellate(self.shapes, 1.0);
        self.canvas.paint(&primitives);
        self.canvas.save(file)
    }

    /// Draws one frame. Returns whether the application wants another one now.
    fn frame(&mut self, events: Vec<Event>) -> bool {
        self.frame_with(RawInput {
            events,
            ..Default::default()
        })
    }

    fn frame_with(&mut self, input: RawInput) -> bool {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            time: Some(self.start.elapsed().as_secs_f64()),
            focused: true,
            ..input
        };
        let view = &mut self.view;
        let output = self.ctx.run_ui(input, |ui| view.draw(ui));
        if let Some(update) = output.platform_output.accesskit_update {
            self.nodes = update.nodes.into_iter().collect();
        }
        self.canvas.update_textures(output.textures_delta);
        self.shapes = output.shapes;
        output
            .viewport_output
            .values()
            .any(|viewport| viewport.repaint_delay.is_zero())
    }

    /// Draws frames until animations and background work have finished.
    fn settle(&mut self) -> Result<()> {
        let deadline = Instant::now() + PATIENCE;
        let mut quiet = 0;
        while quiet < 3 {
            if Instant::now() > deadline {
                bail!("the window did not come to rest");
            }
            let is_busy = self.frame(Vec::new()) || super::worker::is_working(&self.ctx);
            quiet = if is_busy { 0 } else { quiet + 1 };
            std::thread::sleep(Duration::from_millis(16));
        }
        Ok(())
    }

    fn perform(&mut self, step: &Step) -> Result<()> {
        match step {
            Step::Click(label) => {
                let pos = self.reach(label)?;
                let button = |pressed| Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                };
                self.frame(vec![button(true)]);
                self.frame(vec![button(false)]);
            }
            Step::Type(text) => {
                self.frame(vec![Event::Text(text.clone())]);
            }
            Step::Press(modifiers, key) => {
                let event = |pressed| Event::Key {
                    key: *key,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers: *modifiers,
                };
                self.frame(vec![event(true), event(false)]);
            }
            Step::Drop(path) => {
                let file: egui::DroppedFileHandle = Arc::new(DroppedFile(path.clone()));
                self.frame_with(RawInput {
                    dropped_files: vec![file],
                    ..Default::default()
                });
            }
        }
        self.settle()
    }

    /// Moves the pointer to the widget with this label, and scrolls there if it
    /// is out of sight. The topmost one wins when several have the same label.
    fn reach(&mut self, label: &str) -> Result<Pos2> {
        let found = self.find(label)?;
        for &(id, centre) in &found {
            if self.point_at(id, centre) {
                return Ok(centre);
            }
        }
        for (id, _) in found {
            self.frame(vec![Event::AccessKitActionRequest(ActionRequest {
                action: Action::ScrollIntoView,
                target_tree: TreeId::ROOT,
                target_node: id,
                data: None,
            })]);
            self.settle()?;
            let moved = self.find(label)?;
            if let Some(&(id, centre)) = moved.iter().find(|(other, _)| *other == id)
                && self.point_at(id, centre)
            {
                return Ok(centre);
            }
        }
        bail!("`{label}` cannot be clicked: it is hidden, or something covers it")
    }

    /// Moves the pointer there, and tells whether it reaches this widget.
    fn point_at(&mut self, id: NodeId, pos: Pos2) -> bool {
        // What is under the pointer is known from the frame before.
        self.frame(vec![Event::PointerMoved(pos)]);
        self.frame(Vec::new());
        self.ctx.interaction_snapshot(|snapshot| {
            let mut below = snapshot.contains_pointer.iter();
            below.any(|widget| widget.accesskit_id() == id)
        })
    }

    /// Finds the centres of the widgets with this label, from top to bottom,
    /// but groups and tabs last.
    fn find(&self, label: &str) -> Result<Vec<(NodeId, Pos2)>> {
        let mut names = Vec::new();
        let mut found = Vec::new();
        for (id, node) in &self.nodes {
            if node.is_disabled() {
                continue;
            }
            if !node.supports_action(Action::Click) && !node.supports_action(Action::Focus) {
                continue;
            }
            let Some(bounds) = node.bounds() else {
                continue;
            };
            let name = self.name(node);
            // Most labels start with an icon and two spaces.
            let text = name.rsplit("  ").next().unwrap_or_default().trim();
            if text == label || name == label {
                // The window is far smaller than the 2^24 points up to which an
                // `f32` tells all of them apart.
                #[expect(clippy::cast_possible_truncation, reason = "small numbers")]
                let centre = pos2(
                    f64::midpoint(bounds.x0, bounds.x1) as f32,
                    f64::midpoint(bounds.y0, bounds.y1) as f32,
                );
                // Groups and tabs can have the name of what is in them.
                let leads_there = matches!(node.role(), Role::DisclosureTriangle | Role::Tab);
                found.push((leads_there, *id, centre));
            }
            if !text.is_empty() {
                names.push(text.to_owned());
            }
        }
        if !found.is_empty() {
            found.sort_by(|(a, _, at), (b, _, other)| a.cmp(b).then(at.y.total_cmp(&other.y)));
            return Ok(found.into_iter().map(|(_, id, at)| (id, at)).collect());
        }
        names.sort();
        names.dedup();
        bail!(
            "nothing is called `{label}`; there is: {}",
            names.join(", ")
        )
    }

    fn name(&self, node: &Node) -> String {
        let own = node.label().map(ToOwned::to_owned);
        own.unwrap_or_else(|| {
            let labels = node.labelled_by().iter().filter_map(|id| {
                let label = self.nodes.get(id)?;
                label.label().or_else(|| label.value())
            });
            labels.collect::<Vec<_>>().join(" ")
        })
    }
}

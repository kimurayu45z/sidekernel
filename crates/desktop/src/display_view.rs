//! Guest display viewport using `GtkGraphicsOffload` + `GtkPicture` (Desktop Mode & Direct Mode).
//!
//! Supports capture-phase keyboard grab (`Ctrl+Alt` escape to release back to host GNOME) and
//! letterbox-aware pointer coordinate mapping so clicks in black margins never leak to the guest.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use sidekernel_core::{DisplayMode, InputEvent, KeyState, MouseButton};
use sidekernel_display::SoftwareFrame;

use crate::i18n::Strings;
use crate::state::AppState;

/// Full-window guest display viewport with Desktop Mode frame rendering and Direct Mode fallback.
#[derive(Clone)]
pub struct DisplayView {
    pub root: gtk4::Stack,
    picture: gtk4::Picture,
    last_frame_size: Rc<RefCell<(u32, u32)>>,
    input_grabbed: Rc<Cell<bool>>,
    on_grab_changed: Rc<dyn Fn(bool)>,
}

impl DisplayView {
    /// Constructs the display viewport, wiring capture-phase keyboard grab and letterbox-safe pointer
    /// forwarding into the active backend.
    pub fn new(
        state: AppState,
        on_switch_to_desktop: Rc<dyn Fn()>,
        on_grab_changed: Rc<dyn Fn(bool)>,
    ) -> Self {
        let s: Strings = state.strings();
        let root: gtk4::Stack = gtk4::Stack::new();
        root.set_vexpand(true);
        root.set_hexpand(true);
        root.set_transition_type(gtk4::StackTransitionType::Crossfade);

        // Desktop Mode: GtkPicture inside GtkGraphicsOffload (libmks DMA-BUF offload pattern).
        let picture: gtk4::Picture = gtk4::Picture::new();
        picture.set_can_shrink(true);
        picture.set_content_fit(gtk4::ContentFit::Contain);
        picture.set_vexpand(true);
        picture.set_hexpand(true);
        picture.set_focusable(true);

        let offload: gtk4::GraphicsOffload = gtk4::GraphicsOffload::new(Some(&picture));
        offload.set_vexpand(true);
        offload.set_hexpand(true);
        offload.add_css_class("guest-viewport");

        let last_frame_size: Rc<RefCell<(u32, u32)>> = Rc::new(RefCell::new((1280, 720)));
        let input_grabbed: Rc<Cell<bool>> = Rc::new(Cell::new(false));

        // Pointer motion forwarding (ignores black letterbox margins outside the drawn frame rect).
        {
            let motion_ctrl: gtk4::EventControllerMotion = gtk4::EventControllerMotion::new();
            let state_ref: AppState = state.clone();
            let pic_ref: gtk4::Picture = picture.clone();
            let size_ref: Rc<RefCell<(u32, u32)>> = Rc::clone(&last_frame_size);
            motion_ctrl.connect_motion(
                move |_ctrl: &gtk4::EventControllerMotion, x: f64, y: f64| {
                    if let Some(pid) = state_ref.active_profile_id.borrow().clone()
                        && let Some((gx, gy)) =
                            map_widget_to_guest(&pic_ref, *size_ref.borrow(), x, y)
                    {
                        state_ref
                            .backend
                            .push_input_sync(&pid, InputEvent::PointerMove { x: gx, y: gy });
                    }
                },
            );
            picture.add_controller(motion_ctrl);
        }

        // Pointer click forwarding (clicking inside guest viewport focuses & engages keyboard grab).
        {
            let click_ctrl: gtk4::GestureClick = gtk4::GestureClick::new();
            click_ctrl.set_button(0);
            let state_press: AppState = state.clone();
            let pic_press: gtk4::Picture = picture.clone();
            let size_press: Rc<RefCell<(u32, u32)>> = Rc::clone(&last_frame_size);
            let grab_press: Rc<Cell<bool>> = Rc::clone(&input_grabbed);
            let grab_cb_press: Rc<dyn Fn(bool)> = Rc::clone(&on_grab_changed);
            click_ctrl.connect_pressed(
                move |gesture: &gtk4::GestureClick, _n: i32, x: f64, y: f64| {
                    let Some((gx, gy)) =
                        map_widget_to_guest(&pic_press, *size_press.borrow(), x, y)
                    else {
                        return;
                    };
                    pic_press.grab_focus();
                    if !grab_press.get() {
                        grab_press.set(true);
                        grab_cb_press(true);
                    }
                    if let Some(pid) = state_press.active_profile_id.borrow().clone() {
                        let button: MouseButton = map_button(gesture.current_button());
                        state_press.backend.push_input_sync(
                            &pid,
                            InputEvent::PointerButton {
                                button,
                                pressed: true,
                                x: gx,
                                y: gy,
                            },
                        );
                    }
                },
            );

            let state_rel: AppState = state.clone();
            let pic_rel: gtk4::Picture = picture.clone();
            let size_rel: Rc<RefCell<(u32, u32)>> = Rc::clone(&last_frame_size);
            click_ctrl.connect_released(
                move |gesture: &gtk4::GestureClick, _n: i32, x: f64, y: f64| {
                    if let Some(pid) = state_rel.active_profile_id.borrow().clone()
                        && let Some((gx, gy)) =
                            map_widget_to_guest(&pic_rel, *size_rel.borrow(), x, y)
                    {
                        let button: MouseButton = map_button(gesture.current_button());
                        state_rel.backend.push_input_sync(
                            &pid,
                            InputEvent::PointerButton {
                                button,
                                pressed: false,
                                x: gx,
                                y: gy,
                            },
                        );
                    }
                },
            );
            picture.add_controller(click_ctrl);
        }

        // Scroll controller keeps wheel events inside the guest viewport cleanly.
        {
            let scroll_ctrl: gtk4::EventControllerScroll =
                gtk4::EventControllerScroll::new(gtk4::EventControllerScrollFlags::BOTH_AXES);
            let grab_scroll: Rc<Cell<bool>> = Rc::clone(&input_grabbed);
            scroll_ctrl.connect_scroll(
                move |_ctrl: &gtk4::EventControllerScroll,
                      _dx: f64,
                      _dy: f64|
                      -> glib::Propagation {
                    if grab_scroll.get() {
                        glib::Propagation::Stop
                    } else {
                        glib::Propagation::Proceed
                    }
                },
            );
            picture.add_controller(scroll_ctrl);
        }

        // Capture-phase keyboard controller: while grabbed, swallows `Tab`, `F11`, `Ctrl+L`, `Ctrl+N`
        // for the guest OS until the user releases capture via `Ctrl+Alt`.
        {
            let key_ctrl: gtk4::EventControllerKey = gtk4::EventControllerKey::new();
            key_ctrl.set_propagation_phase(gtk4::PropagationPhase::Capture);
            let state_press: AppState = state.clone();
            let grab_press: Rc<Cell<bool>> = Rc::clone(&input_grabbed);
            let grab_cb_press: Rc<dyn Fn(bool)> = Rc::clone(&on_grab_changed);
            key_ctrl.connect_key_pressed(
                move |_ctrl: &gtk4::EventControllerKey,
                      keyval: gdk::Key,
                      keycode: u32,
                      mods: gdk::ModifierType|
                      -> glib::Propagation {
                    if grab_press.get() && is_grab_escape_combo(keyval, mods) {
                        grab_press.set(false);
                        grab_cb_press(false);
                        return glib::Propagation::Stop;
                    }
                    if !grab_press.get() {
                        return glib::Propagation::Proceed;
                    }
                    if let Some(pid) = state_press.active_profile_id.borrow().clone() {
                        let label: Option<String> =
                            keyval.to_unicode().map(|ch: char| ch.to_string());
                        state_press.backend.push_input_sync(
                            &pid,
                            InputEvent::Key {
                                keycode,
                                label,
                                state: KeyState::Pressed,
                            },
                        );
                    }
                    glib::Propagation::Stop
                },
            );
            let state_rel: AppState = state.clone();
            let grab_rel: Rc<Cell<bool>> = Rc::clone(&input_grabbed);
            key_ctrl.connect_key_released(
                move |_ctrl: &gtk4::EventControllerKey,
                      keyval: gdk::Key,
                      keycode: u32,
                      _mods: gdk::ModifierType| {
                    // R16-P2-01: Always forward Ctrl/Alt key-up even right after `Ctrl+Alt`
                    // releases capture so modifiers are never left logically stuck down in guest!
                    let is_escape_mod: bool = matches!(
                        keyval,
                        gdk::Key::Control_L
                            | gdk::Key::Control_R
                            | gdk::Key::Alt_L
                            | gdk::Key::Alt_R
                    );
                    if !grab_rel.get() && !is_escape_mod {
                        return;
                    }
                    if let Some(pid) = state_rel.active_profile_id.borrow().clone() {
                        let label: Option<String> =
                            keyval.to_unicode().map(|ch: char| ch.to_string());
                        state_rel.backend.push_input_sync(
                            &pid,
                            InputEvent::Key {
                                keycode,
                                label,
                                state: KeyState::Released,
                            },
                        );
                    }
                },
            );
            picture.add_controller(key_ctrl);
        }

        root.add_named(&offload, Some("desktop"));

        // Direct Mode placeholder surface.
        let switch_btn: gtk4::Button = gtk4::Button::builder()
            .label(s.switch_to_desktop_mode)
            .halign(gtk4::Align::Center)
            .css_classes(["pill"])
            .build();
        switch_btn.connect_clicked(move |_btn: &gtk4::Button| {
            on_switch_to_desktop();
        });

        let direct_page: adw::StatusPage = adw::StatusPage::builder()
            .icon_name("video-display-symbolic")
            .title(s.direct_mode_title)
            .child(&switch_btn)
            .vexpand(true)
            .hexpand(true)
            .build();
        root.add_named(&direct_page, Some("direct"));
        root.set_visible_child_name("desktop");

        Self {
            root,
            picture,
            last_frame_size,
            input_grabbed,
            on_grab_changed,
        }
    }

    /// Focuses the guest display picture and engages keyboard capture in Desktop Mode.
    pub fn grab_focus_viewport(&self) {
        if self.root.visible_child_name().as_deref() == Some("desktop") {
            self.picture.grab_focus();
            self.set_input_grabbed(true);
        }
    }

    /// Sets or releases guest keyboard capture, notifying the header bar indicator.
    pub fn set_input_grabbed(&self, grabbed: bool) {
        if self.input_grabbed.get() != grabbed {
            self.input_grabbed.set(grabbed);
            (self.on_grab_changed)(grabbed);
        }
        if grabbed {
            self.picture.grab_focus();
        }
    }

    /// Switches between Desktop Mode viewport and Direct Mode status surface.
    pub fn set_mode(&self, mode: DisplayMode) {
        let name: &str = match mode {
            DisplayMode::Desktop => "desktop",
            DisplayMode::Direct => {
                self.set_input_grabbed(false);
                "direct"
            }
        };
        self.root.set_visible_child_name(name);
    }

    /// Uploads a software RGBA/BGRA frame to the GTK4 picture via `gdk::MemoryTexture`.
    pub fn present_software_frame(&self, frame: SoftwareFrame) {
        *self.last_frame_size.borrow_mut() = (frame.width, frame.height);
        let mem_format: gdk::MemoryFormat = match frame.format {
            sidekernel_display::PixelFormat::Rgba8888 => gdk::MemoryFormat::R8g8b8a8,
            sidekernel_display::PixelFormat::Bgra8888 => gdk::MemoryFormat::B8g8r8a8,
            sidekernel_display::PixelFormat::Bgrx8888 => gdk::MemoryFormat::B8g8r8x8,
        };
        let bytes: glib::Bytes = glib::Bytes::from_owned(frame.pixels);
        let texture: gdk::MemoryTexture = gdk::MemoryTexture::new(
            frame.width as i32,
            frame.height as i32,
            mem_format,
            &bytes,
            frame.stride as usize,
        );
        self.picture.set_paintable(Some(&texture));
    }
}

fn is_grab_escape_combo(keyval: gdk::Key, mods: gdk::ModifierType) -> bool {
    let is_ctrl_key: bool = matches!(keyval, gdk::Key::Control_L | gdk::Key::Control_R);
    let is_alt_key: bool = matches!(keyval, gdk::Key::Alt_L | gdk::Key::Alt_R);
    (is_ctrl_key && mods.contains(gdk::ModifierType::ALT_MASK))
        || (is_alt_key && mods.contains(gdk::ModifierType::CONTROL_MASK))
}

fn map_button(gdk_button: u32) -> MouseButton {
    match gdk_button {
        3 => MouseButton::Secondary,
        2 => MouseButton::Middle,
        _ => MouseButton::Primary,
    }
}

/// Maps widget-local coordinates into guest framebuffer coordinates, returning `None` for clicks
/// or motion inside `ContentFit::Contain` black letterbox margins.
fn map_widget_to_guest(
    picture: &gtk4::Picture,
    guest_size: (u32, u32),
    wx: f64,
    wy: f64,
) -> Option<(f64, f64)> {
    let widget_w: f64 = (picture.width().max(1)) as f64;
    let widget_h: f64 = (picture.height().max(1)) as f64;
    let gw: f64 = (guest_size.0.max(1)) as f64;
    let gh: f64 = (guest_size.1.max(1)) as f64;

    let scale: f64 = (widget_w / gw).min(widget_h / gh);
    let draw_w: f64 = gw * scale;
    let draw_h: f64 = gh * scale;
    let offset_x: f64 = (widget_w - draw_w) * 0.5;
    let offset_y: f64 = (widget_h - draw_h) * 0.5;

    if wx < offset_x || wx > offset_x + draw_w || wy < offset_y || wy > offset_y + draw_h {
        return None;
    }

    let gx: f64 = ((wx - offset_x) / scale).clamp(0.0, gw - 1.0);
    let gy: f64 = ((wy - offset_y) / scale).clamp(0.0, gh - 1.0);
    Some((gx, gy))
}

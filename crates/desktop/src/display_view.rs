//! Guest display viewport using `GtkGraphicsOffload` + `GtkPicture` (Desktop Mode & Direct Mode).
//!
//! Zero synthetic mock preview: Direct Mode displays a clean native status surface while the
//! dedicated GPU drives the physical monitor, and Desktop Mode displays live `SKFB`/DMA-BUF
//! frames once streamed from the guest (or a minimal waiting state prior to the first frame).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use sidekernel_core::DisplayMode;
use sidekernel_display::SoftwareFrame;

use crate::i18n::Strings;
use crate::state::AppState;

/// Full-window guest display viewport with Desktop Mode frame rendering and Direct Mode surface.
#[derive(Clone)]
pub struct DisplayView {
    pub root: gtk4::Stack,
    desktop_stack: gtk4::Stack,
    picture: gtk4::Picture,
    switch_btn: gtk4::Button,
    last_frame_size: Rc<RefCell<(u32, u32)>>,
    has_frame: Rc<Cell<bool>>,
    input_grabbed: Rc<Cell<bool>>,
    on_grab_changed: Rc<dyn Fn(bool)>,
}

impl DisplayView {
    /// Constructs the display viewport, wiring capture-phase keyboard release (`Ctrl+Alt`)
    /// for Desktop Mode and clean Direct Mode switching.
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

        // Desktop Mode stack: minimal waiting state until a real SKFB/DMA-BUF frame arrives.
        let desktop_stack: gtk4::Stack = gtk4::Stack::new();
        desktop_stack.set_vexpand(true);
        desktop_stack.set_hexpand(true);
        desktop_stack.set_transition_type(gtk4::StackTransitionType::Crossfade);

        let waiting_page: adw::StatusPage = adw::StatusPage::builder()
            .icon_name("video-display-symbolic")
            .title(s.waiting_display_title)
            .vexpand(true)
            .hexpand(true)
            .build();
        desktop_stack.add_named(&waiting_page, Some("waiting"));

        // Desktop Mode live surface: GtkPicture inside GtkGraphicsOffload (DMA-BUF offload ready).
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

        let last_frame_size: Rc<RefCell<(u32, u32)>> = Rc::new(RefCell::new((1920, 1080)));
        let has_frame: Rc<Cell<bool>> = Rc::new(Cell::new(false));
        let input_grabbed: Rc<Cell<bool>> = Rc::new(Cell::new(false));

        // Pointer click inside active Desktop Mode frame engages keyboard capture.
        {
            let click_ctrl: gtk4::GestureClick = gtk4::GestureClick::new();
            click_ctrl.set_button(0);
            let pic_press: gtk4::Picture = picture.clone();
            let size_press: Rc<RefCell<(u32, u32)>> = Rc::clone(&last_frame_size);
            let grab_press: Rc<Cell<bool>> = Rc::clone(&input_grabbed);
            let grab_cb_press: Rc<dyn Fn(bool)> = Rc::clone(&on_grab_changed);
            click_ctrl.connect_pressed(
                move |_gesture: &gtk4::GestureClick, _n: i32, x: f64, y: f64| {
                    if map_widget_to_guest(&pic_press, *size_press.borrow(), x, y).is_none() {
                        return;
                    }
                    pic_press.grab_focus();
                    if !grab_press.get() {
                        grab_press.set(true);
                        grab_cb_press(true);
                    }
                },
            );
            picture.add_controller(click_ctrl);
        }

        // Capture-phase keyboard controller: releases capture cleanly on `Ctrl+Alt`.
        {
            let key_ctrl: gtk4::EventControllerKey = gtk4::EventControllerKey::new();
            key_ctrl.set_propagation_phase(gtk4::PropagationPhase::Capture);
            let grab_press: Rc<Cell<bool>> = Rc::clone(&input_grabbed);
            let grab_cb_press: Rc<dyn Fn(bool)> = Rc::clone(&on_grab_changed);
            key_ctrl.connect_key_pressed(
                move |_ctrl: &gtk4::EventControllerKey,
                      keyval: gdk::Key,
                      _keycode: u32,
                      mods: gdk::ModifierType|
                      -> glib::Propagation {
                    if grab_press.get() && is_grab_escape_combo(keyval, mods) {
                        grab_press.set(false);
                        grab_cb_press(false);
                        return glib::Propagation::Stop;
                    }
                    if grab_press.get() {
                        glib::Propagation::Stop
                    } else {
                        glib::Propagation::Proceed
                    }
                },
            );
            picture.add_controller(key_ctrl);
        }

        desktop_stack.add_named(&offload, Some("stream"));
        desktop_stack.set_visible_child_name("waiting");
        root.add_named(&desktop_stack, Some("desktop"));

        // Direct Mode surface (physical GPU outputs directly to dedicated display).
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
        root.set_visible_child_name("direct");

        Self {
            root,
            desktop_stack,
            picture,
            switch_btn,
            last_frame_size,
            has_frame,
            input_grabbed,
            on_grab_changed,
        }
    }

    /// Shows or hides the Direct Mode "Switch to Desktop Mode" button (`R44-P1-02`: hidden for
    /// Single-GPU Handoff profiles where Desktop Mode is unavailable).
    pub fn set_allow_desktop_switch(&self, allow: bool) {
        self.switch_btn.set_visible(allow);
    }

    /// Resets any stale frame from a previous session so Desktop Mode awaits a fresh stream.
    pub fn reset_stream(&self) {
        self.has_frame.set(false);
        self.picture.set_paintable(gdk::Paintable::NONE);
        self.desktop_stack.set_visible_child_name("waiting");
        self.set_input_grabbed(false);
    }

    /// Focuses the guest display picture and engages keyboard capture when a live frame is active.
    pub fn grab_focus_viewport(&self) {
        if self.root.visible_child_name().as_deref() == Some("desktop") && self.has_frame.get() {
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

    /// Returns `true` when currently showing Desktop Mode (live `SKFB` viewport).
    pub fn is_desktop_mode(&self) -> bool {
        self.root.visible_child_name().as_deref() == Some("desktop")
    }

    /// Uploads a live `SKFB` RGBA/BGRA frame to the GTK4 picture via `gdk::MemoryTexture`.
    ///
    /// Returns `true` strictly on the `waiting -> stream` first-frame transition so the window can
    /// focus the viewport seamlessly (`R35-P2-03`).
    pub fn present_software_frame(&self, frame: SoftwareFrame) -> bool {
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
        if !self.has_frame.get() {
            self.has_frame.set(true);
            self.desktop_stack.set_visible_child_name("stream");
            return true;
        }
        false
    }
}

fn is_grab_escape_combo(keyval: gdk::Key, mods: gdk::ModifierType) -> bool {
    let is_ctrl_key: bool = matches!(keyval, gdk::Key::Control_L | gdk::Key::Control_R);
    let is_alt_key: bool = matches!(keyval, gdk::Key::Alt_L | gdk::Key::Alt_R);
    (is_ctrl_key && mods.contains(gdk::ModifierType::ALT_MASK))
        || (is_alt_key && mods.contains(gdk::ModifierType::CONTROL_MASK))
}

/// Maps widget-local coordinates into guest framebuffer coordinates, returning `None` for clicks
/// inside `ContentFit::Contain` black letterbox margins.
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

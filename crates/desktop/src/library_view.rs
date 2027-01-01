//! Installed OS Library overview (GNOME Boxes-style card grid).
//!
//! Shows strictly the user's installed/registered `OsProfile`s — never hardcoded OS presets.

use std::rc::Rc;

use gtk4::prelude::*;
use libadwaita as adw;
use sidekernel_core::{GpuDevice, InstanceState, OsProfile};

use crate::i18n::{Strings, state_label};
use crate::os_icons::os_icon_widget;
use crate::state::AppState;

/// Callbacks emitted by `LibraryView` card interactions.
#[derive(Clone)]
pub struct LibraryCallbacks {
    pub on_launch: Rc<dyn Fn(OsProfile)>,
    pub on_open_preferences: Rc<dyn Fn(String)>,
    pub on_set_default: Rc<dyn Fn(String)>,
    pub on_remove_profile: Rc<dyn Fn(String)>,
}

/// Handle to the installed OS library grid.
#[derive(Clone)]
pub struct LibraryView {
    pub root: gtk4::ScrolledWindow,
    flow_box: gtk4::FlowBox,
    state: AppState,
    callbacks: LibraryCallbacks,
}

impl LibraryView {
    /// Constructs the installed OS library view.
    pub fn new(state: AppState, callbacks: LibraryCallbacks) -> Self {
        let flow_box: gtk4::FlowBox = gtk4::FlowBox::builder()
            .selection_mode(gtk4::SelectionMode::None)
            .homogeneous(true)
            .row_spacing(16)
            .column_spacing(16)
            .max_children_per_line(3)
            .min_children_per_line(1)
            .valign(gtk4::Align::Start)
            .margin_top(24)
            .margin_bottom(24)
            .margin_start(24)
            .margin_end(24)
            .build();

        let clamp: adw::Clamp = adw::Clamp::builder()
            .maximum_size(960)
            .tightening_threshold(600)
            .child(&flow_box)
            .build();

        let root: gtk4::ScrolledWindow = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vexpand(true)
            .hexpand(true)
            .child(&clamp)
            .build();

        let view: Self = Self {
            root,
            flow_box,
            state,
            callbacks,
        };
        view.refresh();
        view
    }

    /// Rebuilds the installed OS card grid from persisted `AppConfig::profiles`.
    pub fn refresh(&self) {
        while let Some(child) = self.flow_box.first_child() {
            self.flow_box.remove(&child);
        }
        let s: Strings = self.state.strings();
        let cfg = self.state.config.borrow();
        let profiles: Vec<OsProfile> = cfg.profiles.clone();
        let default_id: Option<String> = cfg.default_profile_id.clone();
        drop(cfg);

        let active_id: Option<String> = self.state.active_profile_id.borrow().clone();
        let active_state: InstanceState = *self.state.active_state.borrow();

        for profile in profiles {
            let is_default: bool = default_id.as_deref() == Some(profile.id.as_str());
            let is_active: bool = active_id.as_deref() == Some(profile.id.as_str());
            let card_state: InstanceState = if is_active {
                active_state
            } else {
                InstanceState::Stopped
            };

            let card: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
            card.add_css_class("card");
            card.add_css_class("os-card");
            if card_state == InstanceState::Running {
                card.add_css_class("running");
            }
            card.set_size_request(260, 148);

            // Top row: Clickable identity region (48px rich OS SVG icon + Name/Status) + menu button.
            let top_row: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            let identity_box: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
            identity_box.set_hexpand(true);
            let icon: gtk4::Image = os_icon_widget(&profile.detected_os, 48);
            identity_box.append(&icon);

            let title_col: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
            title_col.set_hexpand(true);
            title_col.set_valign(gtk4::Align::Center);

            let name_row: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
            let name_lbl: gtk4::Label = gtk4::Label::builder()
                .label(&profile.name)
                .xalign(0.0)
                .ellipsize(gtk4::pango::EllipsizeMode::End)
                .css_classes(["title-4"])
                .build();
            name_row.append(&name_lbl);
            if is_default {
                let star: gtk4::Image = gtk4::Image::builder()
                    .icon_name("starred-symbolic")
                    .pixel_size(14)
                    .css_classes(["accent"])
                    .build();
                name_row.append(&star);
            }
            title_col.append(&name_row);

            // Omit repetitive "Stopped" caption on idle cards; show status dot + label only when active/error.
            if card_state != InstanceState::Stopped {
                let status_row: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
                let dot: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
                dot.add_css_class("status-dot");
                dot.set_valign(gtk4::Align::Center);
                match card_state {
                    InstanceState::Running => dot.add_css_class("running"),
                    InstanceState::Starting | InstanceState::Stopping => {
                        dot.add_css_class("starting")
                    }
                    InstanceState::Failed => dot.add_css_class("failed"),
                    InstanceState::Stopped | InstanceState::Paused => {}
                }
                let st_lbl: gtk4::Label = gtk4::Label::builder()
                    .label(state_label(self.state.locale(), card_state))
                    .xalign(0.0)
                    .css_classes(["dim-label", "caption"])
                    .build();
                status_row.append(&dot);
                status_row.append(&st_lbl);
                title_col.append(&status_row);
            }
            identity_box.append(&title_col);
            top_row.append(&identity_box);

            // Card overflow popover (Set Default / Preferences / Remove).
            let popover: gtk4::Popover = gtk4::Popover::new();
            let pop_box: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
            pop_box.set_margin_top(6);
            pop_box.set_margin_bottom(6);
            pop_box.set_margin_start(6);
            pop_box.set_margin_end(6);

            if !is_default {
                let def_btn: gtk4::Button = gtk4::Button::builder()
                    .label(s.set_default)
                    .css_classes(["flat"])
                    .build();
                let pid_def: String = profile.id.clone();
                let cb_def: Rc<dyn Fn(String)> = Rc::clone(&self.callbacks.on_set_default);
                let pop_def: gtk4::Popover = popover.clone();
                def_btn.connect_clicked(move |_b: &gtk4::Button| {
                    pop_def.popdown();
                    cb_def(pid_def.clone());
                });
                pop_box.append(&def_btn);
            }

            let pref_btn: gtk4::Button = gtk4::Button::builder()
                .label(s.preferences)
                .css_classes(["flat"])
                .build();
            {
                let pid_pref: String = profile.id.clone();
                let cb_pref: Rc<dyn Fn(String)> = Rc::clone(&self.callbacks.on_open_preferences);
                let pop_pref: gtk4::Popover = popover.clone();
                pref_btn.connect_clicked(move |_b: &gtk4::Button| {
                    pop_pref.popdown();
                    cb_pref(pid_pref.clone());
                });
            }
            pop_box.append(&pref_btn);

            let sep: gtk4::Separator = gtk4::Separator::new(gtk4::Orientation::Horizontal);
            pop_box.append(&sep);

            let rm_btn: gtk4::Button = gtk4::Button::builder()
                .label(s.remove_os)
                .css_classes(["flat", "destructive-action"])
                .build();
            {
                let pid_rm: String = profile.id.clone();
                let cb_rm: Rc<dyn Fn(String)> = Rc::clone(&self.callbacks.on_remove_profile);
                let pop_rm: gtk4::Popover = popover.clone();
                rm_btn.connect_clicked(move |_b: &gtk4::Button| {
                    pop_rm.popdown();
                    cb_rm(pid_rm.clone());
                });
            }
            pop_box.append(&rm_btn);
            popover.set_child(Some(&pop_box));

            let menu_btn: gtk4::MenuButton = gtk4::MenuButton::builder()
                .icon_name("view-more-symbolic")
                .popover(&popover)
                .valign(gtk4::Align::Start)
                .css_classes(["flat", "circular"])
                .build();
            top_row.append(&menu_btn);
            card.append(&top_row);

            // Make clicking the entire identity region (48px icon + title) launch/open directly.
            {
                let click: gtk4::GestureClick = gtk4::GestureClick::new();
                let target: OsProfile = profile.clone();
                let cb_launch: Rc<dyn Fn(OsProfile)> = Rc::clone(&self.callbacks.on_launch);
                click.connect_released(
                    move |_g: &gtk4::GestureClick, _n: i32, _x: f64, _y: f64| {
                        cb_launch(target.clone());
                    },
                );
                identity_box.add_controller(click);
            }

            // Bottom row: Compact resource pill + primary Launch / Open button.
            let bottom_row: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
            bottom_row.set_vexpand(true);
            bottom_row.set_valign(gtk4::Align::End);

            let hw_pill: gtk4::Label = gtk4::Label::builder()
                .label(format_card_hw(&profile, &self.state, s))
                .hexpand(true)
                .xalign(0.0)
                .ellipsize(gtk4::pango::EllipsizeMode::End)
                .css_classes(["hw-pill"])
                .build();
            bottom_row.append(&hw_pill);

            let action_label: &str = if card_state == InstanceState::Running {
                s.open_os
            } else {
                s.launch
            };
            let launch_btn: gtk4::Button = gtk4::Button::builder()
                .label(action_label)
                .css_classes(["suggested-action", "pill"])
                .build();
            {
                let target: OsProfile = profile.clone();
                let cb_launch: Rc<dyn Fn(OsProfile)> = Rc::clone(&self.callbacks.on_launch);
                launch_btn.connect_clicked(move |_b: &gtk4::Button| {
                    cb_launch(target.clone());
                });
            }
            bottom_row.append(&launch_btn);
            card.append(&bottom_row);

            let flow_child: gtk4::FlowBoxChild = gtk4::FlowBoxChild::new();
            flow_child.set_focusable(false);
            flow_child.set_child(Some(&card));
            self.flow_box.insert(&flow_child, -1);
        }
    }
}

fn format_card_hw(profile: &OsProfile, state: &AppState, s: Strings) -> String {
    let gpu_short: String = match &profile.resources.gpu_pci_address {
        Some(addr) => state
            .inventory
            .gpus
            .iter()
            .find(|g: &&GpuDevice| &g.pci_address == addr)
            .map(|g: &GpuDevice| g.vendor_name.clone())
            .unwrap_or_else(|| addr.clone()),
        None => s.virtual_display.to_string(),
    };
    format!(
        "{} {} · {} GiB · {}",
        profile.resources.cpu_count,
        s.cpus_unit,
        profile.resources.memory_mib / 1024,
        gpu_short
    )
}

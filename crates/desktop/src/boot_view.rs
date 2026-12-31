//! Clean boot progress screen displayed while an OS profile is starting.

use std::rc::Rc;

use gtk4::prelude::*;
use sidekernel_core::{BootProgress, DetectedOs, OsProfile};

use crate::i18n::{Locale, Strings, boot_stage_label};
use crate::os_icons::{apply_os_icon, os_icon_widget};

/// Handle to update the boot screen's rich OS icon, title, progress bar, and stage label.
#[derive(Clone)]
pub struct BootView {
    pub root: gtk4::Box,
    logo: gtk4::Image,
    title_label: gtk4::Label,
    stage_label: gtk4::Label,
    progress_bar: gtk4::ProgressBar,
}

impl BootView {
    /// Constructs the boot screen widget hierarchy.
    pub fn new(s: Strings, on_cancel: Rc<dyn Fn()>) -> Self {
        let root: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Vertical, 18);
        root.set_valign(gtk4::Align::Center);
        root.set_halign(gtk4::Align::Center);
        root.set_vexpand(true);
        root.set_hexpand(true);

        let logo: gtk4::Image = os_icon_widget(&DetectedOs::Unknown, 80);

        let title_label: gtk4::Label = gtk4::Label::builder()
            .label(s.app_name)
            .css_classes(["title-2"])
            .build();

        let progress_bar: gtk4::ProgressBar = gtk4::ProgressBar::builder()
            .width_request(280)
            .fraction(0.0)
            .build();

        let stage_label: gtk4::Label = gtk4::Label::builder()
            .label("")
            .css_classes(["dim-label"])
            .build();

        let cancel_btn: gtk4::Button = gtk4::Button::builder()
            .label(s.cancel)
            .halign(gtk4::Align::Center)
            .margin_top(8)
            .css_classes(["pill"])
            .build();
        cancel_btn.connect_clicked(move |_btn: &gtk4::Button| {
            on_cancel();
        });

        root.append(&logo);
        root.append(&title_label);
        root.append(&progress_bar);
        root.append(&stage_label);
        root.append(&cancel_btn);

        Self {
            root,
            logo,
            title_label,
            stage_label,
            progress_bar,
        }
    }

    /// Resets the boot screen for a newly launching OS profile, updating its rich OS emblem.
    pub fn reset(&self, profile: &OsProfile) {
        apply_os_icon(&self.logo, &profile.detected_os);
        self.title_label.set_label(&profile.name);
        self.progress_bar.set_fraction(0.05);
        self.stage_label.set_label("");
    }

    /// Applies an incoming `BootProgress` update.
    pub fn update_progress(&self, locale: Locale, progress: &BootProgress) {
        self.progress_bar
            .set_fraction(progress.fraction.clamp(0.0, 1.0));
        self.stage_label
            .set_label(boot_stage_label(locale, progress.stage));
    }
}

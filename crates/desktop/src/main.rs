//! `sidekernel-desktop` — native GNOME GTK4 + libadwaita application for SideKernel.
//!
//! Strictly unprivileged: communicates exclusively with `sidekerneld` (`org.sidekernel.Manager1`)
//! over D-Bus and never accesses `/dev/sidekernel`, `/dev/vfio/*`, or raw block devices directly.

mod boot_view;
mod dbus_client;
mod display_view;
mod hw_tags;
mod i18n;
mod library_view;
mod os_icons;
mod preferences;
mod setup_view;
mod state;
mod window;

use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use tracing_subscriber::EnvFilter;

use crate::dbus_client::DaemonBusKind;
use crate::state::AppState;

/// Canonical reverse-DNS GNOME application ID.
pub const APP_ID: &str = "org.sidekernel.Desktop";

/// Embedded original SideKernel SVG icon.
pub const APP_ICON_SVG: &[u8] =
    include_bytes!("../../../data/icons/hicolor/scalable/apps/org.sidekernel.Desktop.svg");

const APP_CSS: &str = include_str!("style.css");

fn main() -> glib::ExitCode {
    let filter: EnvFilter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let raw_args: Vec<String> = std::env::args().collect();
    let env_session: Option<String> = std::env::var("SIDEKERNEL_SESSION_BUS").ok();
    let bus_kind: DaemonBusKind =
        DaemonBusKind::from_args_and_env(&raw_args, env_session.as_deref());
    let gtk_args: Vec<String> = raw_args
        .into_iter()
        .filter(|a: &String| a != "--session-bus" && a != "--session")
        .collect();

    let app: adw::Application = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::FLAGS_NONE)
        .build();

    app.connect_startup(|app_ref: &adw::Application| {
        load_css();
        register_app_actions_and_accels(app_ref);
    });

    app.connect_activate(move |app_ref: &adw::Application| {
        if let Some(existing_window) = app_ref.active_window() {
            existing_window.present();
            return;
        }
        let shared_state: AppState = AppState::initialize(bus_kind);
        let main_window: adw::ApplicationWindow = window::build_main_window(app_ref, shared_state);
        main_window.present();
    });

    app.run_with_args(&gtk_args)
}

fn register_app_actions_and_accels(app: &adw::Application) {
    let quit_action: gio::SimpleAction = gio::SimpleAction::new("quit", None);
    let app_weak: glib::WeakRef<adw::Application> = app.downgrade();
    quit_action.connect_activate(
        move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
            if let Some(a) = app_weak.upgrade() {
                if let Some(win) = a.active_window() {
                    win.close();
                } else {
                    a.quit();
                }
            }
        },
    );
    app.add_action(&quit_action);

    app.set_accels_for_action("win.toggle-fullscreen", &["F11"]);
    app.set_accels_for_action("win.preferences", &["<Primary>comma"]);
    app.set_accels_for_action("win.add-os", &["<Primary>n"]);
    app.set_accels_for_action("win.show-library", &["<Primary>l"]);
    app.set_accels_for_action("app.quit", &["<Primary>q"]);
}

fn load_css() {
    let provider: gtk4::CssProvider = gtk4::CssProvider::new();
    provider.load_from_string(APP_CSS);
    if let Some(display) = gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

/// Loads the embedded original SVG icon into a `gdk::Texture` if supported by the system loader.
pub fn brand_icon_texture() -> Option<gdk::Texture> {
    let bytes: glib::Bytes = glib::Bytes::from_static(APP_ICON_SVG);
    gdk::Texture::from_bytes(&bytes).ok()
}

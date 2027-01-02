//! Main `AdwApplicationWindow`: header bar, auto-hide fullscreen chrome, installed OS library,
//! OS switcher, keyboard-capture indicator, confirmation dialogs, and lifecycle wiring.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use sidekernel_core::{
    BootProgress, BootStage, CloseBehavior, DetectedOs, DisplayMode, InstanceState, InstanceStatus,
    OsProfile, ShutdownMode,
};
use tokio::sync::mpsc;

use crate::APP_ID;
use crate::boot_view::BootView;
use crate::dbus_client::{DaemonReadiness, FramePollOutcome, ReadinessIssue};
use crate::display_view::DisplayView;
use crate::i18n::{Strings, state_label};
use crate::library_view::{LibraryCallbacks, LibraryView};
use crate::os_icons::{apply_os_icon, os_icon_widget};
use crate::preferences::present_preferences;
use crate::setup_view::build_setup_view;
use crate::state::{AppState, idle_view_name};

type LaunchResult = Result<(), String>;
type StatusPollItem = (String, Result<InstanceStatus, String>);
type FramePollItem = (String, Result<FramePollOutcome, String>);
type RebootResult = Result<(), String>;

fn banner_message_for_issue(s: Strings, issue: ReadinessIssue) -> &'static str {
    match issue {
        ReadinessIssue::DaemonUnreachable => s.banner_daemon_offline,
        ReadinessIssue::NonNativeBackend => s.banner_non_native,
        ReadinessIssue::KernelModuleMissing => s.banner_kernel_missing,
        ReadinessIssue::FirmwareMissing => s.banner_firmware_missing,
        ReadinessIssue::LiveHardwareDisabled => s.banner_live_disabled,
        ReadinessIssue::SingleGpuHandoffDisabled => s.banner_handoff_disabled,
    }
}

/// Builds the main SideKernel GNOME application window.
pub fn build_main_window(app: &adw::Application, state: AppState) -> adw::ApplicationWindow {
    let s: Strings = state.strings();

    let window: adw::ApplicationWindow = adw::ApplicationWindow::builder()
        .application(app)
        .title(s.app_name)
        .default_width(1280)
        .default_height(780)
        .build();

    let toast_overlay: adw::ToastOverlay = adw::ToastOverlay::new();
    let main_stack: gtk4::Stack = gtk4::Stack::new();
    main_stack.set_vexpand(true);
    main_stack.set_hexpand(true);
    main_stack.set_transition_type(gtk4::StackTransitionType::Crossfade);

    // Header bar (moves seamlessly between top bar and auto-hiding fullscreen overlay).
    let header_bar: adw::HeaderBar = adw::HeaderBar::new();

    // Left chrome: context-sensitive Back / Installed OS Library / Add OS button.
    let left_nav_btn: gtk4::Button = gtk4::Button::builder()
        .icon_name("view-grid-symbolic")
        .tooltip_text(s.library_tooltip)
        .visible(false)
        .build();
    header_bar.pack_start(&left_nav_btn);

    // Center: minimal status dot + rich OS SVG icon + profile name (hidden when idle/empty).
    let status_dot: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    status_dot.add_css_class("status-dot");
    status_dot.set_valign(gtk4::Align::Center);
    status_dot.set_visible(false);

    let title_os_icon: gtk4::Image = os_icon_widget(&DetectedOs::Unknown, 18);
    title_os_icon.set_visible(false);

    let title_text: gtk4::Label = gtk4::Label::builder()
        .label(s.app_name)
        .css_classes(["heading"])
        .build();
    let state_badge: gtk4::Label = gtk4::Label::builder()
        .label(state_label(state.locale(), InstanceState::Stopped))
        .css_classes(["dim-label", "caption"])
        .visible(false)
        .build();

    let switcher_box: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    switcher_box.append(&status_dot);
    switcher_box.append(&title_os_icon);
    switcher_box.append(&title_text);
    switcher_box.append(&state_badge);

    let profile_popover: gtk4::Popover = gtk4::Popover::new();
    let profile_list_box: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    profile_list_box.set_margin_top(6);
    profile_list_box.set_margin_bottom(6);
    profile_list_box.set_margin_start(6);
    profile_list_box.set_margin_end(6);
    profile_popover.set_child(Some(&profile_list_box));

    let switcher_btn: gtk4::MenuButton = gtk4::MenuButton::builder()
        .child(&switcher_box)
        .popover(&profile_popover)
        .css_classes(["flat"])
        .tooltip_text(s.switch_os)
        .build();
    header_bar.set_title_widget(Some(&switcher_btn));

    // Right: Keyboard capture indicator, Display Mode quick toggle (only with dedicated GPU),
    // Fullscreen toggle, Power menu, Primary hamburger menu.
    let grab_toggle_btn: gtk4::ToggleButton = gtk4::ToggleButton::builder()
        .icon_name("input-keyboard-symbolic")
        .tooltip_text(s.input_grab_tooltip)
        .visible(false)
        .build();
    header_bar.pack_end(&grab_toggle_btn);

    let display_mode_btn: gtk4::Button = gtk4::Button::builder()
        .icon_name("video-display-symbolic")
        .tooltip_text(s.display_mode_tooltip)
        .action_name("win.toggle-display-mode")
        .visible(false)
        .build();
    header_bar.pack_end(&display_mode_btn);

    let fullscreen_btn: gtk4::Button = gtk4::Button::builder()
        .icon_name("view-fullscreen-symbolic")
        .tooltip_text(s.fullscreen_tooltip)
        .action_name("win.toggle-fullscreen")
        .build();
    header_bar.pack_end(&fullscreen_btn);

    let power_menu: gio::Menu = gio::Menu::new();
    power_menu.append(Some(s.shut_down), Some("win.shutdown"));
    power_menu.append(Some(s.restart), Some("win.restart"));
    let force_section: gio::Menu = gio::Menu::new();
    force_section.append(Some(s.force_power_off), Some("win.force-off"));
    power_menu.append_section(None, &force_section);

    let power_btn: gtk4::MenuButton = gtk4::MenuButton::builder()
        .icon_name("system-shutdown-symbolic")
        .tooltip_text(s.power_tooltip)
        .menu_model(&power_menu)
        .build();
    header_bar.pack_end(&power_btn);

    let primary_menu: gio::Menu = gio::Menu::new();
    primary_menu.append(Some(s.preferences), Some("win.preferences"));
    primary_menu.append(Some(s.all_oses), Some("win.show-library"));
    primary_menu.append(Some(s.add_os), Some("win.add-os"));
    let help_section: gio::Menu = gio::Menu::new();
    help_section.append(Some(s.shortcuts), Some("win.shortcuts"));
    help_section.append(Some(s.about), Some("win.about"));
    primary_menu.append_section(None, &help_section);

    let menu_btn: gtk4::MenuButton = gtk4::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text(s.menu_tooltip)
        .menu_model(&primary_menu)
        .build();
    header_bar.pack_end(&menu_btn);

    // Chrome container using GtkRevealer so fullscreen auto-hides cleanly.
    let header_revealer: gtk4::Revealer = gtk4::Revealer::builder()
        .transition_type(gtk4::RevealerTransitionType::SlideDown)
        .transition_duration(180)
        .reveal_child(true)
        .valign(gtk4::Align::Start)
        .child(&header_bar)
        .build();

    let readiness_banner: adw::Banner = adw::Banner::builder()
        .button_label(s.retry)
        .revealed(false)
        .build();

    let toolbar_view: adw::ToolbarView = adw::ToolbarView::new();
    toolbar_view.add_top_bar(&header_revealer);
    toolbar_view.add_top_bar(&readiness_banner);
    toolbar_view.set_content(Some(&main_stack));

    toast_overlay.set_child(Some(&toolbar_view));
    window.set_content(Some(&toast_overlay));

    // Apply latest `sidekerneld` readiness snapshot to the non-intrusive libadwaita banner.
    let apply_readiness: Rc<dyn Fn(DaemonReadiness)> = {
        let state_ref: AppState = state.clone();
        let banner_ref: adw::Banner = readiness_banner.clone();
        Rc::new(move |rd: DaemonReadiness| {
            let needs_handoff: bool = state_ref
                .config
                .borrow()
                .default_profile()
                .is_some_and(|p: &OsProfile| p.resources.primary_gpu_handoff);
            let issue_opt: Option<ReadinessIssue> = rd.blocking_issue_for_profile(needs_handoff);
            *state_ref.readiness.borrow_mut() = rd;
            match issue_opt {
                Some(issue) => {
                    let s_cur: Strings = state_ref.strings();
                    banner_ref.set_title(banner_message_for_issue(s_cur, issue));
                    banner_ref.set_revealed(true);
                }
                None => {
                    banner_ref.set_revealed(false);
                }
            }
        })
    };

    // Trigger an asynchronous readiness probe against `sidekerneld`.
    let refresh_readiness: Rc<dyn Fn()> = {
        let state_ref: AppState = state.clone();
        let apply_cb: Rc<dyn Fn(DaemonReadiness)> = Rc::clone(&apply_readiness);
        Rc::new(move || {
            let (tx, mut rx): (
                mpsc::Sender<DaemonReadiness>,
                mpsc::Receiver<DaemonReadiness>,
            ) = mpsc::channel(1);
            let daemon = state_ref.daemon.clone();
            state_ref.runtime.spawn(async move {
                let rd: DaemonReadiness = daemon.probe_readiness().await;
                let _ = tx.send(rd).await;
            });
            let apply_done: Rc<dyn Fn(DaemonReadiness)> = Rc::clone(&apply_cb);
            glib::timeout_add_local(Duration::from_millis(40), move || -> glib::ControlFlow {
                if let Ok(rd) = rx.try_recv() {
                    apply_done(rd);
                    return glib::ControlFlow::Break;
                }
                glib::ControlFlow::Continue
            });
        })
    };

    {
        let probe_cb: Rc<dyn Fn()> = Rc::clone(&refresh_readiness);
        readiness_banner.connect_button_clicked(move |_banner: &adw::Banner| {
            probe_cb();
        });
    }

    // Deferred view handles for mutual callbacks.
    let library_view_holder: Rc<RefCell<Option<LibraryView>>> = Rc::new(RefCell::new(None));
    let display_view_holder: Rc<RefCell<Option<DisplayView>>> = Rc::new(RefCell::new(None));

    // Update left nav button & chrome visibility according to visible view, GPU assignment & profile count.
    let sync_chrome_for_view: Rc<dyn Fn()> = {
        let state_ref: AppState = state.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let nav_btn: gtk4::Button = left_nav_btn.clone();
        let mode_btn: gtk4::Button = display_mode_btn.clone();
        let grab_btn: gtk4::ToggleButton = grab_toggle_btn.clone();
        let dv_holder: Rc<RefCell<Option<DisplayView>>> = Rc::clone(&display_view_holder);
        Rc::new(move || {
            let s_cur: Strings = state_ref.strings();
            let count: usize = state_ref.config.borrow().profiles.len();
            let view_name: String = stack_ref
                .visible_child_name()
                .map(|g: glib::GString| g.to_string())
                .unwrap_or_default();
            let is_running: bool = *state_ref.active_state.borrow() == InstanceState::Running;
            let active_prof: Option<OsProfile> = state_ref.active_profile();
            let can_toggle_display_mode: bool =
                active_prof.as_ref().is_some_and(|p: &OsProfile| {
                    let Some(ref bdf) = p.resources.gpu_pci_address else {
                        return false;
                    };
                    !p.resources.primary_gpu_handoff
                        || state_ref
                            .inventory
                            .host_display_fallback_gpu(bdf, &p.resources.extra_pci_addresses)
                            .is_some()
                });
            let is_desktop_mode: bool = active_prof
                .as_ref()
                .is_some_and(|p: &OsProfile| p.display.mode == DisplayMode::Desktop);

            // Direct Mode quick toggle only appears for multi-GPU dedicated assignments (never
            // for Single-GPU Handoff profiles where Desktop Mode is impossible, `R44-P1-02`).
            mode_btn.set_visible(view_name == "display" && is_running && can_toggle_display_mode);
            grab_btn.set_visible(view_name == "display" && is_running && is_desktop_mode);
            if let Some(dv) = dv_holder.borrow().as_ref() {
                dv.set_allow_desktop_switch(can_toggle_display_mode);
                if view_name != "display" {
                    dv.set_input_grabbed(false);
                }
            }

            match view_name.as_str() {
                "library" => {
                    nav_btn.set_icon_name("list-add-symbolic");
                    nav_btn.set_tooltip_text(Some(s_cur.add_os));
                    nav_btn.set_visible(true);
                }
                "setup" => {
                    nav_btn.set_icon_name("go-previous-symbolic");
                    nav_btn.set_tooltip_text(Some(s_cur.back_tooltip));
                    nav_btn.set_visible(count > 0);
                }
                _ => {
                    nav_btn.set_icon_name("view-grid-symbolic");
                    nav_btn.set_tooltip_text(Some(s_cur.library_tooltip));
                    nav_btn.set_visible(count > 0);
                }
            }
        })
    };

    // Shared header status update helper (hides dot & text when idle so First Run stays clean).
    let update_header_state: Rc<dyn Fn(InstanceState)> = {
        let state_ref: AppState = state.clone();
        let dot_ref: gtk4::Box = status_dot.clone();
        let icon_ref: gtk4::Image = title_os_icon.clone();
        let title_ref: gtk4::Label = title_text.clone();
        let badge_ref: gtk4::Label = state_badge.clone();
        let power_ref: gtk4::MenuButton = power_btn.clone();
        let lib_holder: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&library_view_holder);
        let chrome_cb: Rc<dyn Fn()> = Rc::clone(&sync_chrome_for_view);
        Rc::new(move |new_state: InstanceState| {
            *state_ref.active_state.borrow_mut() = new_state;
            dot_ref.remove_css_class("running");
            dot_ref.remove_css_class("starting");
            dot_ref.remove_css_class("failed");
            match new_state {
                InstanceState::Running => dot_ref.add_css_class("running"),
                InstanceState::Starting | InstanceState::Stopping => {
                    dot_ref.add_css_class("starting")
                }
                InstanceState::Failed => dot_ref.add_css_class("failed"),
                InstanceState::Stopped | InstanceState::Paused => {}
            }
            let has_profile: bool = if let Some(prof) = state_ref.active_profile() {
                apply_os_icon(&icon_ref, &prof.detected_os);
                icon_ref.set_visible(true);
                title_ref.set_label(&prof.name);
                true
            } else if new_state != InstanceState::Stopped
                && let Some(active_id) = state_ref.active_profile_id.borrow().clone()
            {
                // R33-P2-01: Re-attached to a CLI-started profile not in local AppConfig.
                apply_os_icon(&icon_ref, &DetectedOs::Unknown);
                icon_ref.set_visible(true);
                title_ref.set_label(&active_id);
                true
            } else {
                icon_ref.set_visible(false);
                title_ref.set_label(state_ref.strings().app_name);
                false
            };

            // Minimalist chrome: show colored dot for active states; only show text badge on
            // transitional/error states so running & idle headers stay uncluttered.
            let show_dot: bool = has_profile && new_state != InstanceState::Stopped;
            let show_badge: bool = has_profile
                && matches!(
                    new_state,
                    InstanceState::Starting
                        | InstanceState::Stopping
                        | InstanceState::Paused
                        | InstanceState::Failed
                );
            dot_ref.set_visible(show_dot);
            badge_ref.set_label(state_label(state_ref.locale(), new_state));
            badge_ref.set_visible(show_badge);

            power_ref.set_sensitive(matches!(
                new_state,
                InstanceState::Running | InstanceState::Starting | InstanceState::Paused
            ));
            if let Some(lib) = lib_holder.borrow().as_ref() {
                lib.refresh();
            }
            chrome_cb();
        })
    };

    // Left nav button click routing.
    {
        let state_ref: AppState = state.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let lib_holder: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&library_view_holder);
        let dv_holder: Rc<RefCell<Option<DisplayView>>> = Rc::clone(&display_view_holder);
        let chrome_cb: Rc<dyn Fn()> = Rc::clone(&sync_chrome_for_view);
        left_nav_btn.connect_clicked(move |_b: &gtk4::Button| {
            let view_name: String = stack_ref
                .visible_child_name()
                .map(|g: glib::GString| g.to_string())
                .unwrap_or_default();
            match view_name.as_str() {
                "library" => stack_ref.set_visible_child_name("setup"),
                "setup" => {
                    let is_running: bool =
                        *state_ref.active_state.borrow() == InstanceState::Running;
                    if is_running {
                        stack_ref.set_visible_child_name("display");
                        if let Some(dv) = dv_holder.borrow().as_ref() {
                            dv.grab_focus_viewport();
                        }
                    } else {
                        if let Some(lib) = lib_holder.borrow().as_ref() {
                            lib.refresh();
                        }
                        let target: &str = idle_view_name(state_ref.config.borrow().profiles.len());
                        stack_ref.set_visible_child_name(target);
                    }
                }
                _ => {
                    if let Some(lib) = lib_holder.borrow().as_ref() {
                        lib.refresh();
                    }
                    stack_ref.set_visible_child_name("library");
                }
            }
            chrome_cb();
        });
    }

    // Views: DisplayView & BootView.
    let on_switch_to_desktop: Rc<dyn Fn()> = {
        let state_ref: AppState = state.clone();
        let dv_holder: Rc<RefCell<Option<DisplayView>>> = Rc::clone(&display_view_holder);
        let chrome_cb: Rc<dyn Fn()> = Rc::clone(&sync_chrome_for_view);
        Rc::new(move || {
            let mut switched: bool = false;
            if let Some(pid) = state_ref.active_profile_id.borrow().clone() {
                let mut cfg = state_ref.config.borrow_mut();
                if let Some(profile) = cfg.find_profile_mut(&pid) {
                    let allow_desktop: bool =
                        !profile.resources.primary_gpu_handoff
                            || profile.resources.gpu_pci_address.as_deref().is_some_and(
                                |bdf: &str| {
                                    state_ref
                                        .inventory
                                        .host_display_fallback_gpu(
                                            bdf,
                                            &profile.resources.extra_pci_addresses,
                                        )
                                        .is_some()
                                },
                            );
                    if allow_desktop {
                        profile.display.mode = DisplayMode::Desktop;
                        switched = true;
                    }
                }
            }
            if !switched {
                return;
            }
            state_ref.persist_config();
            if let Some(dv) = dv_holder.borrow().as_ref() {
                dv.set_mode(DisplayMode::Desktop);
                dv.grab_focus_viewport();
            }
            chrome_cb();
        })
    };

    let sync_grab_from_view: Rc<Cell<bool>> = Rc::new(Cell::new(false));
    let on_grab_changed: Rc<dyn Fn(bool)> = {
        let btn_ref: gtk4::ToggleButton = grab_toggle_btn.clone();
        let syncing: Rc<Cell<bool>> = Rc::clone(&sync_grab_from_view);
        let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
        let rev_ref: gtk4::Revealer = header_revealer.clone();
        Rc::new(move |grabbed: bool| {
            syncing.set(true);
            btn_ref.set_active(grabbed);
            syncing.set(false);
            // R16-P2-01: Releasing keyboard capture in fullscreen reveals the header bar immediately.
            if !grabbed
                && let Some(win) = win_weak.upgrade()
                && win.is_fullscreen()
            {
                rev_ref.set_reveal_child(true);
            }
        })
    };
    let display_view: DisplayView =
        DisplayView::new(state.clone(), on_switch_to_desktop, on_grab_changed);
    *display_view_holder.borrow_mut() = Some(display_view.clone());

    {
        let dv_ref: DisplayView = display_view.clone();
        let syncing: Rc<Cell<bool>> = Rc::clone(&sync_grab_from_view);
        grab_toggle_btn.connect_toggled(move |btn: &gtk4::ToggleButton| {
            if !syncing.get() {
                dv_ref.set_input_grabbed(btn.is_active());
            }
        });
    }

    let on_boot_cancel: Rc<dyn Fn()> = {
        let state_ref: AppState = state.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let header_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        Rc::new(move || {
            // Invalidate in-flight boot poller & abort Tokio start task so UI never teleports!
            let _next_gen: u64 = state_ref.cancel_inflight_launch();
            if let Some(pid) = state_ref.active_profile_id.borrow().clone() {
                let daemon = state_ref.daemon.clone();
                state_ref.runtime.spawn(async move {
                    let _ = daemon.stop_profile(&pid, true).await;
                });
            }
            let target: &str = idle_view_name(state_ref.config.borrow().profiles.len());
            stack_ref.set_visible_child_name(target);
            header_cb(InstanceState::Stopped);
        })
    };
    let boot_view: BootView = BootView::new(s, on_boot_cancel);

    // Core launch function (wired directly to `sidekerneld` over D-Bus; ZERO mock fallback).
    let execute_launch: Rc<dyn Fn(OsProfile)> = {
        let state_ref: AppState = state.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let boot_ref: BootView = boot_view.clone();
        let disp_ref: DisplayView = display_view.clone();
        let header_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        let toast_ref: adw::ToastOverlay = toast_overlay.clone();
        let probe_cb: Rc<dyn Fn()> = Rc::clone(&refresh_readiness);

        Rc::new(move |profile: OsProfile| {
            let cur_state: InstanceState = *state_ref.active_state.borrow();
            let prev_active_id: Option<String> = state_ref.active_profile_id.borrow().clone();

            // If this exact profile is already running, jump straight to display without rebooting!
            if cur_state == InstanceState::Running
                && prev_active_id.as_deref() == Some(profile.id.as_str())
            {
                let effective_mode: DisplayMode = if profile.resources.gpu_pci_address.is_some() {
                    profile.display.mode
                } else {
                    DisplayMode::Desktop
                };
                disp_ref.set_mode(effective_mode);
                stack_ref.set_visible_child_name("display");
                header_cb(InstanceState::Running);
                disp_ref.grab_focus_viewport();
                return;
            }

            // Cancel any in-flight boot poller and stop any previously active partition cleanly
            // so switching OSes never leaves an orphaned running instance in `sidekerneld`!
            let my_gen: u64 = state_ref.cancel_inflight_launch();
            let stop_prev: Option<String> = if matches!(
                cur_state,
                InstanceState::Running | InstanceState::Starting | InstanceState::Paused
            ) {
                prev_active_id.filter(|prev: &String| prev != &profile.id)
            } else {
                None
            };

            *state_ref.active_profile_id.borrow_mut() = Some(profile.id.clone());
            let effective_mode: DisplayMode = if profile.resources.gpu_pci_address.is_some() {
                profile.display.mode
            } else {
                DisplayMode::Desktop
            };
            boot_ref.reset(&profile);
            disp_ref.reset_stream();
            disp_ref.set_mode(effective_mode);
            stack_ref.set_visible_child_name("boot");
            header_cb(InstanceState::Starting);

            let (tx, mut rx): (mpsc::Sender<BootProgress>, mpsc::Receiver<BootProgress>) =
                mpsc::channel(8);
            let (done_tx, mut done_rx): (mpsc::Sender<LaunchResult>, mpsc::Receiver<LaunchResult>) =
                mpsc::channel(1);

            let daemon = state_ref.daemon.clone();
            let profile_bg: OsProfile = profile.clone();
            let join_handle: tokio::task::JoinHandle<()> = state_ref.runtime.spawn(async move {
                let _ = tx
                    .send(BootProgress {
                        stage: BootStage::AllocatingResources,
                        fraction: 0.2,
                    })
                    .await;
                if let Some(prev_id) = stop_prev {
                    let _ = daemon.stop_profile(&prev_id, true).await;
                }
                let _ = tx
                    .send(BootProgress {
                        stage: BootStage::StartingKernel,
                        fraction: 0.55,
                    })
                    .await;
                let res: LaunchResult = daemon.start_profile(&profile_bg).await.map(|_| ());
                if res.is_ok() {
                    let _ = tx
                        .send(BootProgress {
                            stage: BootStage::Ready,
                            fraction: 1.0,
                        })
                        .await;
                }
                let _ = done_tx.send(res).await;
            });
            *state_ref.launch_abort.borrow_mut() = Some(join_handle.abort_handle());

            let state_poll: AppState = state_ref.clone();
            let boot_poll: BootView = boot_ref.clone();
            let disp_poll: DisplayView = disp_ref.clone();
            let stack_poll: gtk4::Stack = stack_ref.clone();
            let header_poll: Rc<dyn Fn(InstanceState)> = Rc::clone(&header_cb);
            let toast_poll: adw::ToastOverlay = toast_ref.clone();
            let probe_poll: Rc<dyn Fn()> = Rc::clone(&probe_cb);

            glib::timeout_add_local(Duration::from_millis(33), move || -> glib::ControlFlow {
                // Stale launch superseded by cancel / OS switch / profile removal: exit immediately!
                if state_poll.launch_generation.get() != my_gen {
                    return glib::ControlFlow::Break;
                }
                while let Ok(progress) = rx.try_recv() {
                    boot_poll.update_progress(state_poll.locale(), &progress);
                }
                if let Ok(result) = done_rx.try_recv() {
                    *state_poll.launch_abort.borrow_mut() = None;
                    if state_poll.launch_generation.get() != my_gen {
                        return glib::ControlFlow::Break;
                    }
                    match result {
                        Ok(()) => {
                            stack_poll.set_visible_child_name("display");
                            header_poll(InstanceState::Running);
                            disp_poll.grab_focus_viewport();
                            probe_poll();
                        }
                        Err(err_msg) => {
                            let target: &str =
                                idle_view_name(state_poll.config.borrow().profiles.len());
                            stack_poll.set_visible_child_name(target);
                            header_poll(InstanceState::Failed);
                            let toast: adw::Toast = adw::Toast::new(&err_msg);
                            toast_poll.add_toast(toast);
                            probe_poll();
                        }
                    }
                    return glib::ControlFlow::Break;
                }
                glib::ControlFlow::Continue
            });
        })
    };

    // Public launch entry point: gates Single-GPU Handoff profiles behind daemon readiness +
    // an explicit GNOME confirmation dialog before pausing the display manager.
    let launch_profile: Rc<dyn Fn(OsProfile)> = {
        let state_ref: AppState = state.clone();
        let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
        let toast_ref: adw::ToastOverlay = toast_overlay.clone();
        let exec_cb: Rc<dyn Fn(OsProfile)> = Rc::clone(&execute_launch);
        Rc::new(move |profile: OsProfile| {
            let already_running_same: bool = *state_ref.active_state.borrow()
                == InstanceState::Running
                && state_ref.active_profile_id.borrow().as_deref() == Some(profile.id.as_str());
            if !profile.resources.primary_gpu_handoff || already_running_same {
                exec_cb(profile);
                return;
            }
            if let Some(issue) = state_ref
                .readiness
                .borrow()
                .blocking_issue_for_profile(true)
            {
                let toast: adw::Toast = adw::Toast::new(banner_message_for_issue(s, issue));
                toast_ref.add_toast(toast);
                return;
            }
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let has_fallback: bool =
                profile
                    .resources
                    .gpu_pci_address
                    .as_deref()
                    .is_some_and(|bdf: &str| {
                        state_ref
                            .inventory
                            .host_display_fallback_gpu(bdf, &profile.resources.extra_pci_addresses)
                            .is_some()
                    });
            let body_text: &str = if has_fallback {
                s.handoff_fallback_confirm_body
            } else {
                s.handoff_confirm_body
            };
            let dialog: adw::AlertDialog = adw::AlertDialog::builder()
                .heading(s.handoff_confirm_heading)
                .body(body_text)
                .build();
            dialog.add_response("cancel", s.cancel);
            dialog.add_response("launch", s.launch);
            dialog.set_response_appearance("launch", adw::ResponseAppearance::Suggested);
            dialog.set_default_response(Some("cancel"));
            dialog.set_close_response("cancel");

            let exec_confirm: Rc<dyn Fn(OsProfile)> = Rc::clone(&exec_cb);
            let prof_confirm: OsProfile = profile;
            dialog.connect_response(None, move |_dlg: &adw::AlertDialog, resp: &str| {
                if resp == "launch" {
                    exec_confirm(prof_confirm.clone());
                }
            });
            dialog.present(Some(&win));
        })
    };

    // Refresh OS switcher popover entries (installed OSes ONLY + Library + Add OS).
    let rebuild_switcher: Rc<dyn Fn()> = {
        let state_ref: AppState = state.clone();
        let list_ref: gtk4::Box = profile_list_box.clone();
        let pop_ref: gtk4::Popover = profile_popover.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let lib_holder: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&library_view_holder);
        let chrome_cb: Rc<dyn Fn()> = Rc::clone(&sync_chrome_for_view);
        let launch_cb: Rc<dyn Fn(OsProfile)> = Rc::clone(&launch_profile);
        Rc::new(move || {
            while let Some(child) = list_ref.first_child() {
                list_ref.remove(&child);
            }
            let profiles: Vec<OsProfile> = state_ref.config.borrow().profiles.clone();
            let active_id: Option<String> = state_ref.active_profile().map(|p: OsProfile| p.id);
            let has_profiles: bool = !profiles.is_empty();

            for profile in profiles {
                let row_btn: gtk4::Button = gtk4::Button::builder().css_classes(["flat"]).build();
                let row_content: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
                let icon: gtk4::Image = os_icon_widget(&profile.detected_os, 20);
                let lbl: gtk4::Label = gtk4::Label::builder()
                    .label(&profile.name)
                    .hexpand(true)
                    .xalign(0.0)
                    .build();
                row_content.append(&icon);
                row_content.append(&lbl);
                if active_id.as_deref() == Some(profile.id.as_str()) {
                    let check: gtk4::Image = gtk4::Image::from_icon_name("object-select-symbolic");
                    row_content.append(&check);
                }
                row_btn.set_child(Some(&row_content));

                let target_profile: OsProfile = profile.clone();
                let pop_close: gtk4::Popover = pop_ref.clone();
                let state_switch: AppState = state_ref.clone();
                let launch_switch: Rc<dyn Fn(OsProfile)> = Rc::clone(&launch_cb);
                row_btn.connect_clicked(move |_b: &gtk4::Button| {
                    pop_close.popdown();
                    {
                        let mut cfg = state_switch.config.borrow_mut();
                        cfg.default_profile_id = Some(target_profile.id.clone());
                    }
                    state_switch.persist_config();
                    launch_switch(target_profile.clone());
                });
                list_ref.append(&row_btn);
            }

            if has_profiles {
                let sep1: gtk4::Separator = gtk4::Separator::new(gtk4::Orientation::Horizontal);
                list_ref.append(&sep1);

                let all_btn: gtk4::Button = gtk4::Button::builder()
                    .label(state_ref.strings().all_oses)
                    .css_classes(["flat"])
                    .build();
                let pop_all: gtk4::Popover = pop_ref.clone();
                let stack_all: gtk4::Stack = stack_ref.clone();
                let lib_all: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&lib_holder);
                let ch_all: Rc<dyn Fn()> = Rc::clone(&chrome_cb);
                all_btn.connect_clicked(move |_b: &gtk4::Button| {
                    pop_all.popdown();
                    if let Some(lib) = lib_all.borrow().as_ref() {
                        lib.refresh();
                    }
                    stack_all.set_visible_child_name("library");
                    ch_all();
                });
                list_ref.append(&all_btn);
            }

            let add_btn: gtk4::Button = gtk4::Button::builder()
                .label(state_ref.strings().add_os)
                .css_classes(["flat"])
                .build();
            let pop_add: gtk4::Popover = pop_ref.clone();
            let stack_add: gtk4::Stack = stack_ref.clone();
            let ch_add: Rc<dyn Fn()> = Rc::clone(&chrome_cb);
            add_btn.connect_clicked(move |_b: &gtk4::Button| {
                pop_add.popdown();
                stack_add.set_visible_child_name("setup");
                ch_add();
            });
            list_ref.append(&add_btn);
        })
    };

    // Helper to present Preferences for a specific profile ID (or active profile).
    let open_preferences_for: Rc<dyn Fn(Option<String>)> = {
        let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
        let state_ref: AppState = state.clone();
        let disp_ref: DisplayView = display_view.clone();
        let toast_ref: adw::ToastOverlay = toast_overlay.clone();
        let switcher_cb: Rc<dyn Fn()> = Rc::clone(&rebuild_switcher);
        let header_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        let apply_outer: Rc<dyn Fn(DaemonReadiness)> = Rc::clone(&apply_readiness);
        Rc::new(move |target_id: Option<String>| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let state_cb: AppState = state_ref.clone();
            let disp_cb: DisplayView = disp_ref.clone();
            let toast_cb: adw::ToastOverlay = toast_ref.clone();
            let sw_cb: Rc<dyn Fn()> = Rc::clone(&switcher_cb);
            let hdr_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&header_cb);
            let apply_cb: Rc<dyn Fn(DaemonReadiness)> = Rc::clone(&apply_outer);
            present_preferences(
                &win,
                state_ref.clone(),
                target_id,
                Rc::new(move |edited_pid: Option<String>, lang_changed: bool| {
                    // Only apply live display mode updates if the edited profile is currently active!
                    let active_id: Option<String> = state_cb.active_profile_id.borrow().clone();
                    if let Some(ref pid) = edited_pid
                        && active_id.as_deref() == Some(pid.as_str())
                        && let Some(profile) = state_cb.config.borrow().find_profile(pid).cloned()
                    {
                        disp_cb.set_mode(profile.display.mode);
                        disp_cb.set_allow_desktop_switch(
                            profile.resources.gpu_pci_address.as_deref().is_some_and(
                                |bdf: &str| {
                                    !profile.resources.primary_gpu_handoff
                                        || state_cb
                                            .inventory
                                            .host_display_fallback_gpu(
                                                bdf,
                                                &profile.resources.extra_pci_addresses,
                                            )
                                            .is_some()
                                },
                            ),
                        );
                    }
                    sw_cb();
                    let cur_st: InstanceState = *state_cb.active_state.borrow();
                    hdr_cb(cur_st);
                    let cached_rd: DaemonReadiness = state_cb.readiness.borrow().clone();
                    apply_cb(cached_rd);
                    if lang_changed {
                        let toast: adw::Toast =
                            adw::Toast::new(state_cb.strings().lang_restart_toast);
                        toast_cb.add_toast(toast);
                    }
                }),
            );
        })
    };

    // LibraryView: installed OS cards with Launch, Set Default, Preferences, and confirmed Remove.
    let library_callbacks: LibraryCallbacks = LibraryCallbacks {
        on_launch: Rc::clone(&launch_profile),
        on_open_preferences: {
            let open_pref: Rc<dyn Fn(Option<String>)> = Rc::clone(&open_preferences_for);
            Rc::new(move |pid: String| open_pref(Some(pid)))
        },
        on_set_default: {
            let state_ref: AppState = state.clone();
            let lib_holder: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&library_view_holder);
            let sw_cb: Rc<dyn Fn()> = Rc::clone(&rebuild_switcher);
            let apply_cb: Rc<dyn Fn(DaemonReadiness)> = Rc::clone(&apply_readiness);
            Rc::new(move |pid: String| {
                state_ref.config.borrow_mut().default_profile_id = Some(pid);
                state_ref.persist_config();
                sw_cb();
                if let Some(lib) = lib_holder.borrow().as_ref() {
                    lib.refresh();
                }
                let cached_rd: DaemonReadiness = state_ref.readiness.borrow().clone();
                apply_cb(cached_rd);
            })
        },
        on_remove_profile: {
            let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
            let state_ref: AppState = state.clone();
            let stack_ref: gtk4::Stack = main_stack.clone();
            let lib_holder: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&library_view_holder);
            let sw_cb: Rc<dyn Fn()> = Rc::clone(&rebuild_switcher);
            let hdr_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
            Rc::new(move |pid: String| {
                let Some(win) = win_weak.upgrade() else {
                    return;
                };
                let s_cur: Strings = state_ref.strings();
                let target_name: String = state_ref
                    .config
                    .borrow()
                    .find_profile(&pid)
                    .map(|p: &OsProfile| p.name.clone())
                    .unwrap_or_default();
                let alert: adw::AlertDialog = adw::AlertDialog::builder()
                    .heading(s_cur.remove_confirm_heading)
                    .body(&target_name)
                    .build();
                alert.add_response("cancel", s_cur.cancel);
                alert.add_response("remove", s_cur.remove_confirm_action);
                alert.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
                alert.set_default_response(Some("cancel"));
                alert.set_close_response("cancel");

                let st_rm: AppState = state_ref.clone();
                let stack_rm: gtk4::Stack = stack_ref.clone();
                let lib_rm: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&lib_holder);
                let sw_rm: Rc<dyn Fn()> = Rc::clone(&sw_cb);
                let hdr_rm: Rc<dyn Fn(InstanceState)> = Rc::clone(&hdr_cb);
                alert.connect_response(None, move |_dlg: &adw::AlertDialog, response: &str| {
                    if response != "remove" {
                        return;
                    }
                    let was_active: bool =
                        st_rm.active_profile_id.borrow().as_deref() == Some(pid.as_str());
                    if was_active {
                        let _next_gen: u64 = st_rm.cancel_inflight_launch();
                        let daemon = st_rm.daemon.clone();
                        let pid_stop: String = pid.clone();
                        st_rm.runtime.spawn(async move {
                            let _ = daemon.stop_profile(&pid_stop, true).await;
                        });
                    }
                    let (remaining, next_default_id): (usize, Option<String>) = {
                        let mut cfg = st_rm.config.borrow_mut();
                        cfg.remove_profile(&pid);
                        let next_def: Option<String> =
                            cfg.default_profile().map(|p: &OsProfile| p.id.clone());
                        (cfg.profiles.len(), next_def)
                    };
                    if was_active {
                        *st_rm.active_profile_id.borrow_mut() = next_default_id;
                    }
                    st_rm.persist_config();
                    sw_rm();
                    if remaining == 0 {
                        stack_rm.set_visible_child_name("setup");
                    } else if let Some(lib) = lib_rm.borrow().as_ref() {
                        lib.refresh();
                    }
                    let next_st: InstanceState = if was_active {
                        InstanceState::Stopped
                    } else {
                        *st_rm.active_state.borrow()
                    };
                    hdr_rm(next_st);
                });
                alert.present(Some(&win));
            })
        },
    };
    let library_view: LibraryView = LibraryView::new(state.clone(), library_callbacks);
    *library_view_holder.borrow_mut() = Some(library_view.clone());

    // SetupView: persists new profile as default, navigates to Library, and launches.
    let on_profile_created: Rc<dyn Fn(OsProfile)> = {
        let state_ref: AppState = state.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let launch_cb: Rc<dyn Fn(OsProfile)> = Rc::clone(&launch_profile);
        let switcher_cb: Rc<dyn Fn()> = Rc::clone(&rebuild_switcher);
        let chrome_cb: Rc<dyn Fn()> = Rc::clone(&sync_chrome_for_view);
        let apply_cb: Rc<dyn Fn(DaemonReadiness)> = Rc::clone(&apply_readiness);
        let lib_holder: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&library_view_holder);
        Rc::new(move |profile: OsProfile| {
            {
                let mut cfg = state_ref.config.borrow_mut();
                cfg.default_profile_id = Some(profile.id.clone());
                cfg.upsert_profile(profile.clone());
            }
            state_ref.persist_config();
            switcher_cb();
            if let Some(lib) = lib_holder.borrow().as_ref() {
                lib.refresh();
            }
            // R44-P2-01: Transition out of Setup before launching so canceling a Single-GPU
            // Handoff confirmation dialog lands cleanly in Library without duplicating profiles.
            stack_ref.set_visible_child_name("library");
            chrome_cb();
            let cached_rd: DaemonReadiness = state_ref.readiness.borrow().clone();
            apply_cb(cached_rd);
            launch_cb(profile);
        })
    };
    let setup_view: adw::StatusPage = build_setup_view(&window, state.clone(), on_profile_created);

    main_stack.add_named(&setup_view, Some("setup"));
    main_stack.add_named(&library_view.root, Some("library"));
    main_stack.add_named(&boot_view.root, Some("boot"));
    main_stack.add_named(&display_view.root, Some("display"));

    // Authoritative `sidekerneld` status poller (500 ms while running): detects guest-initiated
    // shutdown (`SKRS` -> `SK_STOP` -> `SK_RELEASE`), runtime errors, or daemon disconnect (`R33-P2-01`).
    {
        let state_poll: AppState = state.clone();
        let stack_poll: gtk4::Stack = main_stack.clone();
        let header_poll: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        let toast_poll: adw::ToastOverlay = toast_overlay.clone();
        let probe_poll: Rc<dyn Fn()> = Rc::clone(&refresh_readiness);
        let poll_in_flight: Rc<Cell<bool>> = Rc::new(Cell::new(false));
        let (st_tx, mut st_rx): (mpsc::Sender<StatusPollItem>, mpsc::Receiver<StatusPollItem>) =
            mpsc::channel(2);

        glib::timeout_add_local(Duration::from_millis(500), move || -> glib::ControlFlow {
            while let Ok((polled_pid, res)) = st_rx.try_recv() {
                poll_in_flight.set(false);
                let cur_pid: Option<String> = state_poll.active_profile_id.borrow().clone();
                if cur_pid.as_deref() != Some(polled_pid.as_str()) {
                    continue;
                }
                let prev_state: InstanceState = *state_poll.active_state.borrow();
                if prev_state != InstanceState::Running {
                    continue;
                }
                match res {
                    Ok(inst_status) => {
                        if matches!(
                            inst_status.state,
                            InstanceState::Stopped | InstanceState::Failed
                        ) {
                            let target: &str =
                                idle_view_name(state_poll.config.borrow().profiles.len());
                            stack_poll.set_visible_child_name(target);
                            header_poll(inst_status.state);
                            if let Some(err_msg) = inst_status.last_error {
                                toast_poll.add_toast(adw::Toast::new(&err_msg));
                            }
                        }
                    }
                    Err(err_msg) => {
                        // R33-P2-01: Daemon exited or disconnected while running — update UI & banner!
                        let target: &str =
                            idle_view_name(state_poll.config.borrow().profiles.len());
                        stack_poll.set_visible_child_name(target);
                        header_poll(InstanceState::Failed);
                        toast_poll.add_toast(adw::Toast::new(&err_msg));
                        probe_poll();
                    }
                }
            }

            let cur_state: InstanceState = *state_poll.active_state.borrow();
            if cur_state == InstanceState::Running
                && !poll_in_flight.get()
                && let Some(pid) = state_poll.active_profile_id.borrow().clone()
            {
                poll_in_flight.set(true);
                let daemon = state_poll.daemon.clone();
                let tx_clone: mpsc::Sender<StatusPollItem> = st_tx.clone();
                state_poll.runtime.spawn(async move {
                    let res: Result<InstanceStatus, String> = daemon.instance_status(&pid).await;
                    let _ = tx_clone.send((pid, res)).await;
                });
            }
            glib::ControlFlow::Continue
        });
    }

    // Authoritative `sidekerneld` live Desktop Mode `SKFB` frame consumer (~30 FPS while running
    // in Desktop Mode): receives sealed `O_RDONLY` `memfd` frames via D-Bus `SCM_RIGHTS` with
    // zero mock fallback and zero backpressure pile-up.
    {
        let state_frame: AppState = state.clone();
        let stack_frame: gtk4::Stack = main_stack.clone();
        let disp_frame: DisplayView = display_view.clone();
        let frame_in_flight: Rc<Cell<bool>> = Rc::new(Cell::new(false));
        let last_seq_for_pid: Rc<RefCell<(String, u64)>> =
            Rc::new(RefCell::new((String::new(), 0)));
        let (fr_tx, mut fr_rx): (mpsc::Sender<FramePollItem>, mpsc::Receiver<FramePollItem>) =
            mpsc::channel(2);

        glib::timeout_add_local(Duration::from_millis(33), move || -> glib::ControlFlow {
            while let Ok((polled_pid, res)) = fr_rx.try_recv() {
                frame_in_flight.set(false);
                let cur_pid: Option<String> = state_frame.active_profile_id.borrow().clone();
                if cur_pid.as_deref() != Some(polled_pid.as_str()) {
                    continue;
                }
                match res {
                    Ok(FramePollOutcome::NoFrameYet) => {
                        // R35-P1-02: Clear cached sequence so post-reboot seq=1 is never skipped!
                        let mut prev = last_seq_for_pid.borrow_mut();
                        if prev.0 == polled_pid {
                            prev.1 = 0;
                        }
                    }
                    Ok(FramePollOutcome::Unchanged) => {}
                    Ok(FramePollOutcome::NewFrame(frame)) => {
                        *last_seq_for_pid.borrow_mut() = (polled_pid, frame.sequence);
                        let first_frame: bool = disp_frame.present_software_frame(frame);
                        // R35-P2-03: Focus viewport automatically upon first Desktop Mode frame arrival.
                        if first_frame
                            && stack_frame.visible_child_name().as_deref() == Some("display")
                        {
                            disp_frame.grab_focus_viewport();
                        }
                    }
                    Err(_) => {}
                }
            }

            let cur_state: InstanceState = *state_frame.active_state.borrow();
            if cur_state != InstanceState::Running {
                let mut prev = last_seq_for_pid.borrow_mut();
                if prev.1 != 0 {
                    prev.1 = 0;
                }
            } else if disp_frame.is_desktop_mode()
                && !frame_in_flight.get()
                && let Some(pid) = state_frame.active_profile_id.borrow().clone()
            {
                let after_seq: u64 = {
                    let prev = last_seq_for_pid.borrow();
                    if prev.0 == pid { prev.1 } else { 0 }
                };
                frame_in_flight.set(true);
                let daemon = state_frame.daemon.clone();
                let tx_clone: mpsc::Sender<FramePollItem> = fr_tx.clone();
                state_frame.runtime.spawn(async move {
                    let res: Result<FramePollOutcome, String> =
                        daemon.poll_next_frame(&pid, after_seq).await;
                    let _ = tx_clone.send((pid, res)).await;
                });
            }
            glib::ControlFlow::Continue
        });
    }

    // Fullscreen auto-hide chrome: never collapse while any HeaderBar popover is open!
    {
        let motion: gtk4::EventControllerMotion = gtk4::EventControllerMotion::new();
        let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
        let rev_ref: gtk4::Revealer = header_revealer.clone();
        let sw_btn: gtk4::MenuButton = switcher_btn.clone();
        let pw_btn: gtk4::MenuButton = power_btn.clone();
        let mn_btn: gtk4::MenuButton = menu_btn.clone();
        motion.connect_motion(
            move |_ctrl: &gtk4::EventControllerMotion, _x: f64, y: f64| {
                let Some(win) = win_weak.upgrade() else {
                    return;
                };
                if win.is_fullscreen() {
                    let any_popover_open: bool =
                        sw_btn.is_active() || pw_btn.is_active() || mn_btn.is_active();
                    if y <= 10.0 || any_popover_open {
                        rev_ref.set_reveal_child(true);
                    } else if y > 56.0 {
                        rev_ref.set_reveal_child(false);
                    }
                }
            },
        );
        window.add_controller(motion);
    }

    // Keep header bar & fullscreen icon synchronized with fullscreen state.
    {
        let rev_ref: gtk4::Revealer = header_revealer.clone();
        let fs_btn: gtk4::Button = fullscreen_btn.clone();
        let tb_ref: adw::ToolbarView = toolbar_view.clone();
        let hb_ref: adw::HeaderBar = header_bar.clone();
        window.connect_fullscreened_notify(move |win: &adw::ApplicationWindow| {
            let is_fs: bool = win.is_fullscreen();
            tb_ref.set_extend_content_to_top_edge(is_fs);
            rev_ref.set_reveal_child(!is_fs);
            if is_fs {
                hb_ref.add_css_class("fullscreen-chrome");
                fs_btn.set_icon_name("view-restore-symbolic");
            } else {
                hb_ref.remove_css_class("fullscreen-chrome");
                fs_btn.set_icon_name("view-fullscreen-symbolic");
            }
        });
    }

    // Register window GActions.
    register_window_actions(
        &window,
        state.clone(),
        main_stack.clone(),
        display_view.clone(),
        Rc::clone(&library_view_holder),
        Rc::clone(&update_header_state),
        Rc::clone(&sync_chrome_for_view),
        Rc::clone(&open_preferences_for),
    );

    // Handle window close safely across Running / Starting / Paused states, awaiting async
    // graceful shutdown before allowing GTK to tear down the process!
    {
        let state_close: AppState = state.clone();
        let header_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        let close_confirmed: Rc<Cell<bool>> = Rc::new(Cell::new(false));
        let shutdown_in_progress: Rc<Cell<bool>> = Rc::new(Cell::new(false));

        let perform_graceful_stop_then_close =
            move |st: AppState,
                  hdr: Rc<dyn Fn(InstanceState)>,
                  confirmed: Rc<Cell<bool>>,
                  in_prog: Rc<Cell<bool>>,
                  win_weak: glib::WeakRef<adw::ApplicationWindow>| {
                if in_prog.get() {
                    return;
                }
                in_prog.set(true);
                let _next_gen: u64 = st.cancel_inflight_launch();
                hdr(InstanceState::Stopping);
                let (tx, mut rx): (mpsc::Sender<()>, mpsc::Receiver<()>) = mpsc::channel(1);
                let pid_opt: Option<String> = st.active_profile_id.borrow().clone();
                let daemon = st.daemon.clone();
                st.runtime.spawn(async move {
                    if let Some(pid) = pid_opt {
                        let _ = daemon.stop_profile(&pid, false).await;
                    }
                    let _ = tx.send(()).await;
                });
                glib::timeout_add_local(Duration::from_millis(33), move || -> glib::ControlFlow {
                    if rx.try_recv().is_ok() {
                        hdr(InstanceState::Stopped);
                        confirmed.set(true);
                        if let Some(w) = win_weak.upgrade() {
                            w.close();
                        }
                        return glib::ControlFlow::Break;
                    }
                    glib::ControlFlow::Continue
                });
            };

        window.connect_close_request(move |win: &adw::ApplicationWindow| -> glib::Propagation {
            if close_confirmed.get() {
                return glib::Propagation::Proceed;
            }
            if shutdown_in_progress.get() {
                return glib::Propagation::Stop;
            }
            let cur_state: InstanceState = *state_close.active_state.borrow();
            let active_partition: bool = matches!(
                cur_state,
                InstanceState::Running | InstanceState::Starting | InstanceState::Paused
            );
            if !active_partition {
                return glib::Propagation::Proceed;
            }
            let behavior: CloseBehavior = state_close.config.borrow().close_behavior;
            match behavior {
                CloseBehavior::KeepRunning => glib::Propagation::Proceed,
                CloseBehavior::PowerOff => {
                    perform_graceful_stop_then_close(
                        state_close.clone(),
                        Rc::clone(&header_cb),
                        Rc::clone(&close_confirmed),
                        Rc::clone(&shutdown_in_progress),
                        win.downgrade(),
                    );
                    glib::Propagation::Stop
                }
                CloseBehavior::Ask => {
                    let s_cur: Strings = state_close.strings();
                    let alert: adw::AlertDialog = adw::AlertDialog::builder()
                        .heading(s_cur.close_ask_heading)
                        .build();
                    alert.add_response("cancel", s_cur.cancel);
                    alert.add_response("keep", s_cur.close_keep_running);
                    alert.add_response("poweroff", s_cur.shut_down);
                    alert.set_response_appearance("poweroff", adw::ResponseAppearance::Destructive);
                    alert.set_default_response(Some("keep"));
                    alert.set_close_response("cancel");

                    let st_ask: AppState = state_close.clone();
                    let hdr_ask: Rc<dyn Fn(InstanceState)> = Rc::clone(&header_cb);
                    let flag_ask: Rc<Cell<bool>> = Rc::clone(&close_confirmed);
                    let prog_ask: Rc<Cell<bool>> = Rc::clone(&shutdown_in_progress);
                    let win_weak: glib::WeakRef<adw::ApplicationWindow> = win.downgrade();
                    alert.connect_response(None, move |_dlg: &adw::AlertDialog, resp: &str| {
                        match resp {
                            "keep" => {
                                flag_ask.set(true);
                                if let Some(w) = win_weak.upgrade() {
                                    w.close();
                                }
                            }
                            "poweroff" => {
                                perform_graceful_stop_then_close(
                                    st_ask.clone(),
                                    Rc::clone(&hdr_ask),
                                    Rc::clone(&flag_ask),
                                    Rc::clone(&prog_ask),
                                    win_weak.clone(),
                                );
                            }
                            _ => {}
                        }
                    });
                    alert.present(Some(win));
                    glib::Propagation::Stop
                }
            }
        });
    }

    rebuild_switcher();

    // Initial landing view (instant, non-blocking) while probing live `sidekerneld` over D-Bus:
    // - If `sidekerneld` already runs an OS -> re-attach directly to its display surface!
    // - Else if `sidekerneld` is ready & a default profile exists -> zero-friction auto-launch!
    // - Else -> stay cleanly on Library/Setup with the non-intrusive `adw::Banner` (zero Mock!).
    let initial_view: &str = idle_view_name(state.config.borrow().profiles.len());
    main_stack.set_visible_child_name(initial_view);
    update_header_state(InstanceState::Stopped);

    {
        let (init_tx, mut init_rx): (
            mpsc::Sender<DaemonReadiness>,
            mpsc::Receiver<DaemonReadiness>,
        ) = mpsc::channel(1);
        let daemon = state.daemon.clone();
        state.runtime.spawn(async move {
            let rd: DaemonReadiness = daemon.probe_readiness().await;
            let _ = init_tx.send(rd).await;
        });

        let state_init: AppState = state.clone();
        let stack_init: gtk4::Stack = main_stack.clone();
        let disp_init: DisplayView = display_view.clone();
        let apply_init: Rc<dyn Fn(DaemonReadiness)> = Rc::clone(&apply_readiness);
        let header_init: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        let launch_init: Rc<dyn Fn(OsProfile)> = Rc::clone(&launch_profile);
        let toast_init: adw::ToastOverlay = toast_overlay.clone();
        glib::timeout_add_local(Duration::from_millis(33), move || -> glib::ControlFlow {
            if let Ok(rd) = init_rx.try_recv() {
                let is_ready: bool = rd.is_launch_ready();
                let running_id: Option<String> = rd.active_profile_id.clone();
                apply_init(rd);

                // R33-P2-01: Never interrupt a launch or Setup flow the user already started
                // while the initial D-Bus readiness probe was in flight!
                if state_init.launch_generation.get() != 0
                    || *state_init.active_state.borrow() != InstanceState::Stopped
                {
                    return glib::ControlFlow::Break;
                }

                if let Some(active_id) = running_id {
                    *state_init.active_profile_id.borrow_mut() = Some(active_id.clone());
                    let mode: DisplayMode = state_init
                        .config
                        .borrow()
                        .find_profile(&active_id)
                        .map(|p: &OsProfile| {
                            if p.resources.gpu_pci_address.is_some() {
                                p.display.mode
                            } else {
                                DisplayMode::Desktop
                            }
                        })
                        .unwrap_or(DisplayMode::Direct);
                    disp_init.set_mode(mode);
                    stack_init.set_visible_child_name("display");
                    header_init(InstanceState::Running);
                } else if is_ready
                    && stack_init.visible_child_name().as_deref() != Some("setup")
                    && let Some(default_profile) =
                        state_init.config.borrow().default_profile().cloned()
                {
                    // R43-P0-05: Never auto-launch Single-GPU Handoff profiles on startup so
                    // restarting GDM after guest exit (or pre-start rollback) never triggers an
                    // infinite GNOME teardown loop. Instead surface any last_error toast cleanly.
                    if default_profile.resources.primary_gpu_handoff {
                        let daemon_err = state_init.daemon.clone();
                        let pid_err: String = default_profile.id.clone();
                        let toast_err: adw::ToastOverlay = toast_init.clone();
                        let (etx, mut erx): (
                            mpsc::Sender<Option<String>>,
                            mpsc::Receiver<Option<String>>,
                        ) = mpsc::channel(1);
                        state_init.runtime.spawn(async move {
                            let msg: Option<String> = daemon_err
                                .instance_status(&pid_err)
                                .await
                                .ok()
                                .and_then(|st: InstanceStatus| st.last_error);
                            let _ = etx.send(msg).await;
                        });
                        glib::timeout_add_local(Duration::from_millis(40), move || {
                            if let Ok(opt_msg) = erx.try_recv() {
                                if let Some(msg) = opt_msg
                                    && !msg.trim().is_empty()
                                {
                                    let toast: adw::Toast = adw::Toast::new(&msg);
                                    toast.set_timeout(8);
                                    toast_err.add_toast(toast);
                                }
                                return glib::ControlFlow::Break;
                            }
                            glib::ControlFlow::Continue
                        });
                    } else {
                        launch_init(default_profile);
                    }
                }
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        });
    }

    window
}

#[allow(clippy::too_many_arguments)]
fn register_window_actions(
    window: &adw::ApplicationWindow,
    state: AppState,
    main_stack: gtk4::Stack,
    display_view: DisplayView,
    library_view_holder: Rc<RefCell<Option<LibraryView>>>,
    update_header_state: Rc<dyn Fn(InstanceState)>,
    sync_chrome_for_view: Rc<dyn Fn()>,
    open_preferences_for: Rc<dyn Fn(Option<String>)>,
) {
    // Fullscreen toggle (`F11`).
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("toggle-fullscreen", None);
        let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                if let Some(win) = win_weak.upgrade() {
                    if win.is_fullscreen() {
                        win.unfullscreen();
                    } else {
                        win.fullscreen();
                    }
                }
            },
        );
        window.add_action(&action);
    }

    // Quick Display Mode toggle (Desktop Mode <-> Direct Mode — requires dedicated GPU).
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("toggle-display-mode", None);
        let state_ref: AppState = state.clone();
        let disp_ref: DisplayView = display_view.clone();
        let chrome_cb: Rc<dyn Fn()> = Rc::clone(&sync_chrome_for_view);
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                let mut next_mode: Option<DisplayMode> = None;
                if let Some(pid) = state_ref.active_profile_id.borrow().clone() {
                    let mut cfg = state_ref.config.borrow_mut();
                    if let Some(profile) = cfg.find_profile_mut(&pid)
                        && let Some(ref bdf) = profile.resources.gpu_pci_address
                        && (!profile.resources.primary_gpu_handoff
                            || state_ref
                                .inventory
                                .host_display_fallback_gpu(
                                    bdf,
                                    &profile.resources.extra_pci_addresses,
                                )
                                .is_some())
                    {
                        let toggled: DisplayMode = match profile.display.mode {
                            DisplayMode::Desktop => DisplayMode::Direct,
                            DisplayMode::Direct => DisplayMode::Desktop,
                        };
                        profile.display.mode = toggled;
                        next_mode = Some(toggled);
                    }
                }
                if let Some(mode) = next_mode {
                    state_ref.persist_config();
                    disp_ref.set_mode(mode);
                    if mode == DisplayMode::Desktop {
                        disp_ref.grab_focus_viewport();
                    }
                    chrome_cb();
                }
            },
        );
        window.add_action(&action);
    }

    // Graceful shutdown.
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("shutdown", None);
        let state_ref: AppState = state.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let header_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                stop_active_instance(
                    &state_ref,
                    ShutdownMode::Graceful,
                    &stack_ref,
                    Rc::clone(&header_cb),
                );
            },
        );
        window.add_action(&action);
    }

    // Force power off (with destructive confirmation dialog).
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("force-off", None);
        let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
        let state_ref: AppState = state.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let header_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                let Some(win) = win_weak.upgrade() else {
                    return;
                };
                let s_cur: Strings = state_ref.strings();
                let alert: adw::AlertDialog = adw::AlertDialog::builder()
                    .heading(s_cur.force_off_confirm_heading)
                    .build();
                alert.add_response("cancel", s_cur.cancel);
                alert.add_response("force", s_cur.force_power_off);
                alert.set_response_appearance("force", adw::ResponseAppearance::Destructive);
                alert.set_default_response(Some("cancel"));
                alert.set_close_response("cancel");

                let st_f: AppState = state_ref.clone();
                let stack_f: gtk4::Stack = stack_ref.clone();
                let hdr_f: Rc<dyn Fn(InstanceState)> = Rc::clone(&header_cb);
                alert.connect_response(None, move |_dlg: &adw::AlertDialog, resp: &str| {
                    if resp == "force" {
                        stop_active_instance(
                            &st_f,
                            ShutdownMode::Force,
                            &stack_f,
                            Rc::clone(&hdr_f),
                        );
                    }
                });
                alert.present(Some(&win));
            },
        );
        window.add_action(&action);
    }

    // Restart.
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("restart", None);
        let state_ref: AppState = state.clone();
        let header_cb: Rc<dyn Fn(InstanceState)> = Rc::clone(&update_header_state);
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                if let Some(pid) = state_ref.active_profile_id.borrow().clone() {
                    let my_gen: u64 = state_ref.cancel_inflight_launch();
                    header_cb(InstanceState::Starting);
                    let (tx, mut rx): (mpsc::Sender<RebootResult>, mpsc::Receiver<RebootResult>) =
                        mpsc::channel(1);
                    let daemon = state_ref.daemon.clone();
                    state_ref.runtime.spawn(async move {
                        let res: Result<(), String> = daemon.reboot_profile(&pid).await;
                        let _ = tx.send(res).await;
                    });
                    let st_poll: AppState = state_ref.clone();
                    let cb_done: Rc<dyn Fn(InstanceState)> = Rc::clone(&header_cb);
                    glib::timeout_add_local(
                        Duration::from_millis(50),
                        move || -> glib::ControlFlow {
                            if st_poll.launch_generation.get() != my_gen {
                                return glib::ControlFlow::Break;
                            }
                            if let Ok(res) = rx.try_recv() {
                                match res {
                                    Ok(()) => cb_done(InstanceState::Running),
                                    Err(_) => cb_done(InstanceState::Failed),
                                }
                                return glib::ControlFlow::Break;
                            }
                            glib::ControlFlow::Continue
                        },
                    );
                }
            },
        );
        window.add_action(&action);
    }

    // Preferences dialog (`Ctrl+,`).
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("preferences", None);
        let open_pref: Rc<dyn Fn(Option<String>)> = Rc::clone(&open_preferences_for);
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                open_pref(None);
            },
        );
        window.add_action(&action);
    }

    // Show Installed OS Library (`Ctrl+L`).
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("show-library", None);
        let state_ref: AppState = state.clone();
        let stack_ref: gtk4::Stack = main_stack.clone();
        let lib_holder: Rc<RefCell<Option<LibraryView>>> = Rc::clone(&library_view_holder);
        let chrome_cb: Rc<dyn Fn()> = Rc::clone(&sync_chrome_for_view);
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                let target: &str = idle_view_name(state_ref.config.borrow().profiles.len());
                if target == "library"
                    && let Some(lib) = lib_holder.borrow().as_ref()
                {
                    lib.refresh();
                }
                stack_ref.set_visible_child_name(target);
                chrome_cb();
            },
        );
        window.add_action(&action);
    }

    // Add OS view (`Ctrl+N`).
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("add-os", None);
        let stack_ref: gtk4::Stack = main_stack.clone();
        let chrome_cb: Rc<dyn Fn()> = Rc::clone(&sync_chrome_for_view);
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                stack_ref.set_visible_child_name("setup");
                chrome_cb();
            },
        );
        window.add_action(&action);
    }

    // Keyboard Shortcuts dialog (clean libadwaita PreferencesDialog — zero deprecated APIs).
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("shortcuts", None);
        let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
        let state_ref: AppState = state.clone();
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                let Some(win) = win_weak.upgrade() else {
                    return;
                };
                present_shortcuts_dialog(&win, state_ref.strings());
            },
        );
        window.add_action(&action);
    }

    // About SideKernel dialog (localized tagline).
    {
        let action: gio::SimpleAction = gio::SimpleAction::new("about", None);
        let win_weak: glib::WeakRef<adw::ApplicationWindow> = window.downgrade();
        let state_ref: AppState = state.clone();
        action.connect_activate(
            move |_a: &gio::SimpleAction, _param: Option<&glib::Variant>| {
                let Some(win) = win_weak.upgrade() else {
                    return;
                };
                let s_cur: Strings = state_ref.strings();
                let about: adw::AboutDialog = adw::AboutDialog::builder()
                    .application_name(s_cur.app_name)
                    .application_icon(APP_ID)
                    .version(env!("CARGO_PKG_VERSION"))
                    .developer_name("SideKernel Contributors")
                    .comments(s_cur.about_tagline)
                    .website("https://sidekernel.org")
                    .build();
                about.present(Some(&win));
            },
        );
        window.add_action(&action);
    }
}

fn present_shortcuts_dialog(parent: &adw::ApplicationWindow, s: Strings) {
    let dialog: adw::PreferencesDialog = adw::PreferencesDialog::new();
    dialog.set_title(s.shortcuts);
    let page: adw::PreferencesPage = adw::PreferencesPage::new();
    let group: adw::PreferencesGroup = adw::PreferencesGroup::new();

    let entries: [(&str, &str); 6] = [
        (s.release_grab_shortcut, "Ctrl + Alt"),
        (s.fullscreen_tooltip, "F11"),
        (s.preferences, "Ctrl + ,"),
        (s.all_oses, "Ctrl + L"),
        (s.add_os, "Ctrl + N"),
        (s.quit, "Ctrl + Q"),
    ];
    for (label, accel) in entries {
        let row: adw::ActionRow = adw::ActionRow::builder().title(label).build();
        let pill: gtk4::Label = gtk4::Label::builder()
            .label(accel)
            .css_classes(["keycap"])
            .valign(gtk4::Align::Center)
            .build();
        row.add_suffix(&pill);
        group.add(&row);
    }
    page.add(&group);
    dialog.add(&page);
    dialog.present(Some(parent));
}

fn stop_active_instance(
    state: &AppState,
    mode: ShutdownMode,
    stack: &gtk4::Stack,
    update_header_state: Rc<dyn Fn(InstanceState)>,
) {
    let Some(pid) = state.active_profile_id.borrow().clone() else {
        return;
    };
    let my_gen: u64 = state.cancel_inflight_launch();
    update_header_state(InstanceState::Stopping);
    let (tx, mut rx): (mpsc::Sender<()>, mpsc::Receiver<()>) = mpsc::channel(1);
    let daemon = state.daemon.clone();
    let force: bool = mode == ShutdownMode::Force;
    state.runtime.spawn(async move {
        let _ = daemon.stop_profile(&pid, force).await;
        let _ = tx.send(()).await;
    });

    let state_poll: AppState = state.clone();
    let stack_poll: gtk4::Stack = stack.clone();
    glib::timeout_add_local(Duration::from_millis(40), move || -> glib::ControlFlow {
        if state_poll.launch_generation.get() != my_gen {
            return glib::ControlFlow::Break;
        }
        if rx.try_recv().is_ok() {
            let target: &str = idle_view_name(state_poll.config.borrow().profiles.len());
            stack_poll.set_visible_child_name(target);
            update_header_state(InstanceState::Stopped);
            return glib::ControlFlow::Break;
        }
        glib::ControlFlow::Continue
    });
}

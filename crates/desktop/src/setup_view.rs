//! First-run and Add OS setup screen centered on `AdwStatusPage`.
//!
//! Never shows hardcoded OS presets: users pick an ISO or an existing unmounted disk,
//! and SideKernel automatically detects the OS family to provide a rich icon and defaults.

use std::cell::RefCell;
use std::rc::Rc;

use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use sidekernel_core::{
    BootSource, DetectedOs, GpuDevice, OsProfile, ResourceAllocation, StorageDevice,
    detect_os_from_hint,
};
use sidekernel_resource::recommend_allocation;

use crate::brand_icon_texture;
use crate::i18n::Strings;
use crate::os_icons::{apply_os_icon, os_icon_widget};
use crate::state::AppState;

/// Callback invoked when the user registers an installed OS or ISO install and requests launch.
pub type OnProfileCreated = Rc<dyn Fn(OsProfile)>;

/// Builds the clean scrollable `AdwStatusPage` setup view (ISO / Existing Installation + live rich OS icon).
pub fn build_setup_view(
    parent_window: &adw::ApplicationWindow,
    state: AppState,
    on_created: OnProfileCreated,
) -> gtk4::ScrolledWindow {
    let s: Strings = state.strings();

    let status_page: adw::StatusPage = adw::StatusPage::builder()
        .title(s.setup_title)
        .vexpand(true)
        .hexpand(true)
        .build();

    if let Some(tex) = brand_icon_texture() {
        status_page.set_paintable(Some(&tex));
    } else {
        status_page.set_icon_name(Some("computer-symbolic"));
    }

    let clamp: adw::Clamp = adw::Clamp::builder()
        .maximum_size(460)
        .tightening_threshold(360)
        .build();

    let form_box: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Vertical, 18);

    let selected_iso: Rc<RefCell<String>> = Rc::new(RefCell::new(String::new()));
    let use_existing_mode: Rc<RefCell<bool>> = Rc::new(RefCell::new(false));
    let detected_os_state: Rc<RefCell<DetectedOs>> = Rc::new(RefCell::new(DetectedOs::Unknown));

    let source_group: adw::PreferencesGroup = adw::PreferencesGroup::new();

    // Provisioning mode: Install from ISO or Use Existing Installation.
    let mode_labels: gtk4::StringList = gtk4::StringList::new(&[s.install_iso, s.use_existing]);
    let mode_row: adw::ComboRow = adw::ComboRow::builder()
        .title(s.disk_target)
        .model(&mode_labels)
        .selected(0)
        .build();
    source_group.add(&mode_row);

    // ISO chooser row.
    let iso_row: adw::ActionRow = adw::ActionRow::builder()
        .title(s.choose_iso)
        .activatable(true)
        .build();
    let iso_value_label: gtk4::Label = gtk4::Label::builder()
        .label(s.select_iso_placeholder)
        .css_classes(["dim-label"])
        .ellipsize(gtk4::pango::EllipsizeMode::Middle)
        .max_width_chars(24)
        .build();
    iso_row.add_suffix(&iso_value_label);
    let iso_icon: gtk4::Image = gtk4::Image::from_icon_name("folder-open-symbolic");
    iso_row.add_suffix(&iso_icon);
    source_group.add(&iso_row);

    // Existing installation disk chooser row (strictly excludes mounted/LUKS/LVM/swap host disks).
    let mut disk_entries: Vec<String> = Vec::<String>::new();
    let mut disk_paths: Vec<String> = Vec::<String>::new();
    for disk in &state.inventory.storage_devices {
        let d: &StorageDevice = disk;
        if !d.has_mounted_partitions {
            disk_entries.push(format!("{} ({} GiB)", d.model, d.size_gib));
            disk_paths.push(d.device_path.clone());
        }
    }
    let has_unmounted_disks: bool = !disk_entries.is_empty();
    if !has_unmounted_disks {
        disk_entries.push(s.no_unmounted_disk.to_string());
        disk_paths.push(String::new());
    }
    let disk_str_refs: Vec<&str> = disk_entries
        .iter()
        .map(|entry: &String| entry.as_str())
        .collect();
    let disk_list: gtk4::StringList = gtk4::StringList::new(&disk_str_refs);
    let existing_disk_row: adw::ComboRow = adw::ComboRow::builder()
        .title(s.existing_disk_label)
        .model(&disk_list)
        .sensitive(has_unmounted_disks)
        .visible(false)
        .build();
    source_group.add(&existing_disk_row);

    // Optional label for the installed OS (prefixed with live rich DetectedOs SVG badge).
    let name_row: adw::EntryRow = adw::EntryRow::builder().title(s.os_name_label).build();
    let detected_icon: gtk4::Image = os_icon_widget(&DetectedOs::Unknown, 28);
    name_row.add_prefix(&detected_icon);
    source_group.add(&name_row);

    form_box.append(&source_group);

    // Auto-detected hardware partition summary pill.
    let initial_rec: ResourceAllocation =
        recommend_allocation(&state.inventory, &DetectedOs::Unknown);
    let hw_pill: gtk4::Label = gtk4::Label::builder()
        .label(format_recommendation_pill(&initial_rec, &state, s))
        .halign(gtk4::Align::Center)
        .css_classes(["hw-pill"])
        .build();
    form_box.append(&hw_pill);

    // Prominent Launch button — disabled until a genuine ISO or unmounted disk is chosen (no fallback paths!).
    let launch_btn: gtk4::Button = gtk4::Button::builder()
        .label(s.launch)
        .halign(gtk4::Align::Center)
        .sensitive(false)
        .css_classes(["suggested-action", "pill"])
        .build();
    form_box.append(&launch_btn);

    clamp.set_child(Some(&form_box));
    status_page.set_child(Some(&clamp));

    let scroller: gtk4::ScrolledWindow = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .hexpand(true)
        .child(&status_page)
        .build();

    // Reactive readiness helper: Launch is enabled ONLY when a concrete valid source is selected.
    let sync_launch_ready: Rc<dyn Fn()> = {
        let existing_flag: Rc<RefCell<bool>> = Rc::clone(&use_existing_mode);
        let iso_path_ref: Rc<RefCell<String>> = Rc::clone(&selected_iso);
        let disk_row_ref: adw::ComboRow = existing_disk_row.clone();
        let disk_paths_ref: Vec<String> = disk_paths.clone();
        let btn_ref: gtk4::Button = launch_btn.clone();
        Rc::new(move || {
            let ready: bool = if *existing_flag.borrow() {
                let idx: usize = disk_row_ref.selected() as usize;
                disk_paths_ref
                    .get(idx)
                    .is_some_and(|p: &String| !p.is_empty())
            } else {
                !iso_path_ref.borrow().is_empty()
            };
            btn_ref.set_sensitive(ready);
        })
    };

    // Helper to refresh rich OS SVG badge and hardware pill from ISO/disk/name hints.
    let refresh_detection: Rc<dyn Fn(&str)> = {
        let state_ref: AppState = state.clone();
        let det_state: Rc<RefCell<DetectedOs>> = Rc::clone(&detected_os_state);
        let icon_ref: gtk4::Image = detected_icon.clone();
        let pill_ref: gtk4::Label = hw_pill.clone();
        Rc::new(move |hint: &str| {
            let detected: DetectedOs = detect_os_from_hint(hint);
            apply_os_icon(&icon_ref, &detected);
            let rec: ResourceAllocation = recommend_allocation(&state_ref.inventory, &detected);
            pill_ref.set_label(&format_recommendation_pill(&rec, &state_ref, s));
            *det_state.borrow_mut() = detected;
        })
    };

    // Live OS icon enrichment when user types an OS name.
    {
        let iso_path_ref: Rc<RefCell<String>> = Rc::clone(&selected_iso);
        let refresh_cb: Rc<dyn Fn(&str)> = Rc::clone(&refresh_detection);
        name_row.connect_changed(move |entry: &adw::EntryRow| {
            let typed: String = entry.text().to_string();
            let combined: String = format!("{} {}", iso_path_ref.borrow(), typed);
            refresh_cb(&combined);
        });
    }

    // Toggle ISO vs Existing Disk rows.
    {
        let iso_row_ref: adw::ActionRow = iso_row.clone();
        let disk_row_ref: adw::ComboRow = existing_disk_row.clone();
        let mode_flag: Rc<RefCell<bool>> = Rc::clone(&use_existing_mode);
        let disk_paths_ref: Vec<String> = disk_paths.clone();
        let iso_path_ref: Rc<RefCell<String>> = Rc::clone(&selected_iso);
        let name_ref: adw::EntryRow = name_row.clone();
        let refresh_cb: Rc<dyn Fn(&str)> = Rc::clone(&refresh_detection);
        let ready_cb: Rc<dyn Fn()> = Rc::clone(&sync_launch_ready);
        mode_row.connect_selected_notify(move |row: &adw::ComboRow| {
            let is_existing: bool = row.selected() == 1;
            *mode_flag.borrow_mut() = is_existing;
            iso_row_ref.set_visible(!is_existing);
            disk_row_ref.set_visible(is_existing);
            if is_existing {
                let idx: usize = disk_row_ref.selected() as usize;
                let hint: &str = disk_paths_ref
                    .get(idx)
                    .map(|p: &String| p.as_str())
                    .unwrap_or("");
                let combined: String = format!("{hint} {}", name_ref.text());
                refresh_cb(&combined);
            } else {
                let combined: String = format!("{} {}", iso_path_ref.borrow(), name_ref.text());
                refresh_cb(&combined);
            }
            ready_cb();
        });
    }

    // Refresh detection & readiness when existing disk combo changes.
    {
        let disk_paths_ref: Vec<String> = disk_paths.clone();
        let name_ref: adw::EntryRow = name_row.clone();
        let refresh_cb: Rc<dyn Fn(&str)> = Rc::clone(&refresh_detection);
        let ready_cb: Rc<dyn Fn()> = Rc::clone(&sync_launch_ready);
        existing_disk_row.connect_selected_notify(move |row: &adw::ComboRow| {
            let idx: usize = row.selected() as usize;
            let hint: &str = disk_paths_ref
                .get(idx)
                .map(|p: &String| p.as_str())
                .unwrap_or("");
            let combined: String = format!("{hint} {}", name_ref.text());
            refresh_cb(&combined);
            ready_cb();
        });
    }

    // Native GTK4 FileDialog for ISO selection -> triggers automatic OS type detection.
    {
        let win_weak: gtk4::glib::WeakRef<adw::ApplicationWindow> = parent_window.downgrade();
        let iso_path_ref: Rc<RefCell<String>> = Rc::clone(&selected_iso);
        let iso_lbl_ref: gtk4::Label = iso_value_label.clone();
        let name_row_ref: adw::EntryRow = name_row.clone();
        let refresh_cb: Rc<dyn Fn(&str)> = Rc::clone(&refresh_detection);
        let ready_cb: Rc<dyn Fn()> = Rc::clone(&sync_launch_ready);
        iso_row.connect_activated(move |_row: &adw::ActionRow| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let filter: gtk4::FileFilter = gtk4::FileFilter::new();
            filter.add_suffix("iso");
            filter.set_name(Some("ISO Images"));
            let filters: gtk4::gio::ListStore = gtk4::gio::ListStore::new::<gtk4::FileFilter>();
            filters.append(&filter);

            let dialog: gtk4::FileDialog = gtk4::FileDialog::builder()
                .title(s.choose_iso)
                .filters(&filters)
                .build();

            let path_store: Rc<RefCell<String>> = Rc::clone(&iso_path_ref);
            let label_store: gtk4::Label = iso_lbl_ref.clone();
            let name_entry: adw::EntryRow = name_row_ref.clone();
            let detect_cb: Rc<dyn Fn(&str)> = Rc::clone(&refresh_cb);
            let ready_done: Rc<dyn Fn()> = Rc::clone(&ready_cb);
            dialog.open(
                Some(&win),
                gtk4::gio::Cancellable::NONE,
                move |res: Result<gtk4::gio::File, gtk4::glib::Error>| {
                    if let Ok(file) = res
                        && let Some(path) = file.path()
                    {
                        let full: String = path.to_string_lossy().to_string();
                        let base: String = path
                            .file_name()
                            .map(|n: &std::ffi::OsStr| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| full.clone());
                        *path_store.borrow_mut() = full.clone();
                        label_store.set_label(&base);
                        detect_cb(&full);
                        if name_entry.text().trim().is_empty() {
                            let stem: String = path
                                .file_stem()
                                .map(|st: &std::ffi::OsStr| {
                                    st.to_string_lossy().replace(['_', '-'], " ")
                                })
                                .unwrap_or_default();
                            name_entry.set_text(&stem);
                        }
                        ready_done();
                    }
                },
            );
        });
    }

    // Launch action: strictly requires a concrete user-chosen ISO or unmounted disk (zero fallbacks!).
    {
        let state_ref: AppState = state.clone();
        let disk_row_ref: adw::ComboRow = existing_disk_row.clone();
        let iso_path_ref: Rc<RefCell<String>> = Rc::clone(&selected_iso);
        let iso_lbl_ref: gtk4::Label = iso_value_label.clone();
        let existing_flag: Rc<RefCell<bool>> = Rc::clone(&use_existing_mode);
        let det_state: Rc<RefCell<DetectedOs>> = Rc::clone(&detected_os_state);
        let name_row_ref: adw::EntryRow = name_row.clone();
        let disk_paths_owned: Vec<String> = disk_paths;
        let ready_cb: Rc<dyn Fn()> = Rc::clone(&sync_launch_ready);

        launch_btn.connect_clicked(move |_btn: &gtk4::Button| {
            let detected: DetectedOs = det_state.borrow().clone();
            let rec: ResourceAllocation = recommend_allocation(&state_ref.inventory, &detected);
            let boot_source: BootSource = if *existing_flag.borrow() {
                let idx: usize = disk_row_ref.selected() as usize;
                let Some(chosen) = disk_paths_owned
                    .get(idx)
                    .filter(|p: &&String| !p.is_empty())
                    .cloned()
                else {
                    return;
                };
                BootSource::ExistingDisk {
                    disk_path: chosen,
                    read_only_probe: true,
                }
            } else {
                let iso_chosen: String = iso_path_ref.borrow().clone();
                if iso_chosen.is_empty() {
                    return;
                }
                let target_disk: String = state_ref
                    .inventory
                    .recommended_dedicated_storage()
                    .map(|d: &StorageDevice| d.device_path.clone())
                    .unwrap_or_else(|| String::from("/var/lib/sidekernel/os.img"));
                BootSource::InstallIso {
                    iso_path: iso_chosen,
                    target_disk_path: target_disk,
                    virtual_disk_size_gib: 128,
                }
            };

            let custom_name: String = name_row_ref.text().to_string();
            let profile: OsProfile = OsProfile::new(custom_name, detected, boot_source, rec);

            // Reset form fields so subsequent "Add OS…" starts clean.
            name_row_ref.set_text("");
            iso_path_ref.borrow_mut().clear();
            iso_lbl_ref.set_label(s.select_iso_placeholder);
            ready_cb();

            on_created(profile);
        });
    }

    scroller
}

fn format_recommendation_pill(rec: &ResourceAllocation, state: &AppState, s: Strings) -> String {
    let gpu_label: String = match &rec.gpu_pci_address {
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
        rec.cpu_count,
        s.cpus_unit,
        rec.memory_mib / 1024,
        gpu_label
    )
}

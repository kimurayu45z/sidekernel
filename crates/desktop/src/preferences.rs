//! Native GNOME `AdwPreferencesDialog` for per-OS hardware, display/audio, and global behavior settings.

use std::rc::Rc;

use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use sidekernel_core::{
    BackendKind, BootSource, CloseBehavior, DetectedOs, DisplayMode, GpuDevice, LanguagePreference,
    OsProfile, detect_os_from_hint,
};

use crate::i18n::Strings;
use crate::os_icons::os_icon_widget;
use crate::state::{AppState, assignable_gpus};

const RESOLUTIONS: &[(u32, u32, &str)] = &[
    (1280, 720, "1280 × 720"),
    (1920, 1080, "1920 × 1080"),
    (2560, 1440, "2560 × 1440"),
    (3840, 2160, "3840 × 2160"),
];

const REFRESH_RATES: &[(u32, &str)] = &[(60, "60 Hz"), (120, "120 Hz"), (144, "144 Hz")];

/// Callback invoked when the preferences dialog closes: `(edited_profile_id, language_changed)`.
pub type OnPreferencesSaved = Rc<dyn Fn(Option<String>, bool)>;

struct ProfileControls {
    profile_id: String,
    name_entry: adw::EntryRow,
    cpu_row: adw::SpinRow,
    mem_row: adw::SpinRow,
    gpu_row: adw::ComboRow,
    gpu_options: Vec<(Option<String>, bool)>,
    disp_mode_row: adw::ComboRow,
    res_row: adw::ComboRow,
    hz_row: adw::ComboRow,
    clipboard_row: adw::SwitchRow,
    audio_out_row: adw::SwitchRow,
    mic_row: adw::SwitchRow,
    autostart_row: adw::SwitchRow,
    secure_boot_row: adw::SwitchRow,
    tpm2_row: adw::SwitchRow,
}

/// Presents the libadwaita Preferences Dialog scoped to `target_profile_id` (or active profile)
/// plus global application behavior. When 0 OS profiles exist, per-OS pages are omitted cleanly.
pub fn present_preferences(
    parent: &adw::ApplicationWindow,
    state: AppState,
    target_profile_id: Option<String>,
    on_updated: OnPreferencesSaved,
) {
    let s: Strings = state.strings();
    let dialog: adw::PreferencesDialog = adw::PreferencesDialog::builder()
        .content_width(640)
        .content_height(600)
        .build();

    let target_profile: Option<OsProfile> = match target_profile_id {
        Some(ref id) => state.config.borrow().find_profile(id).cloned(),
        None => state.active_profile(),
    };
    if let Some(ref prof) = target_profile {
        dialog.set_title(&prof.name);
    } else {
        dialog.set_title(s.preferences);
    }
    let initial_language: LanguagePreference = state.config.borrow().language;

    // Build per-OS pages ONLY when an installed OS profile is being edited (no ghost controls!).
    let mut profile_controls: Option<ProfileControls> = None;
    let mut autostart_row_opt: Option<adw::SwitchRow> = None;
    let mut secure_boot_row_opt: Option<adw::SwitchRow> = None;
    let mut tpm2_row_opt: Option<adw::SwitchRow> = None;

    if let Some(prof) = target_profile {
        // --- Page 1: Hardware ---
        let hw_page: adw::PreferencesPage = adw::PreferencesPage::builder()
            .title(s.pref_hardware)
            .icon_name("computer-symbolic")
            .build();

        let identity_group: adw::PreferencesGroup = adw::PreferencesGroup::new();
        let name_entry: adw::EntryRow = adw::EntryRow::builder()
            .title(s.os_name_label)
            .text(&prof.name)
            .build();
        let icon: gtk4::Image = os_icon_widget(&prof.detected_os, 24);
        name_entry.add_prefix(&icon);
        identity_group.add(&name_entry);
        hw_page.add(&identity_group);

        let compute_group: adw::PreferencesGroup = adw::PreferencesGroup::new();

        let max_cpus: f64 = state.inventory.cpu.logical_cpus.saturating_sub(1).max(2) as f64;
        let cur_cpus: f64 = (prof.resources.cpu_count as f64).clamp(1.0, max_cpus);
        let cpu_row: adw::SpinRow = adw::SpinRow::with_range(1.0, max_cpus, 1.0);
        cpu_row.set_title(s.pref_cpus);
        cpu_row.set_value(cur_cpus);
        compute_group.add(&cpu_row);

        let max_mem_gib: f64 =
            ((state.inventory.total_memory_mib / 1024).saturating_sub(4)).max(4) as f64;
        let cur_mem_gib: f64 = ((prof.resources.memory_mib / 1024) as f64).clamp(2.0, max_mem_gib);
        let mem_row: adw::SpinRow = adw::SpinRow::with_range(2.0, max_mem_gib, 1.0);
        mem_row.set_title(s.pref_memory_gib);
        mem_row.set_value(cur_mem_gib);
        compute_group.add(&mem_row);

        // GPU selector:
        // Always offers Virtual Display, every assignable secondary GPU (zero DM bounce), AND
        // the host's primary (`boot_vga=1`) GPU via Primary GPU Handoff (suspends GNOME on 1-GPU
        // hosts, or switches GNOME onto a remaining secondary KMS GPU on 2+ GPU hosts!).
        let mut gpu_labels: Vec<String> = vec![s.virtual_display.to_string()];
        let mut gpu_options: Vec<(Option<String>, bool)> = vec![(None, false)];
        let mut selected_gpu_idx: u32 = 0;

        for gpu in assignable_gpus(&state.inventory) {
            let g: &GpuDevice = gpu;
            if !prof.resources.primary_gpu_handoff
                && prof.resources.gpu_pci_address.as_deref() == Some(g.pci_address.as_str())
            {
                selected_gpu_idx = gpu_labels.len() as u32;
            }
            gpu_labels.push(g.display_name.clone());
            gpu_options.push((Some(g.pci_address.clone()), false));
        }
        if let Some(primary_gpu) = state.inventory.primary_gpu_handoff_candidate() {
            if prof.resources.primary_gpu_handoff
                && prof.resources.gpu_pci_address.as_deref()
                    == Some(primary_gpu.pci_address.as_str())
            {
                selected_gpu_idx = gpu_labels.len() as u32;
            }
            gpu_labels.push(format!("{} ({})", primary_gpu.display_name, s.handoff_tag));
            gpu_options.push((Some(primary_gpu.pci_address.clone()), true));
        }
        let gpu_label_refs: Vec<&str> = gpu_labels.iter().map(|v: &String| v.as_str()).collect();
        let gpu_model: gtk4::StringList = gtk4::StringList::new(&gpu_label_refs);
        let gpu_row: adw::ComboRow = adw::ComboRow::builder()
            .title(s.pref_gpu)
            .model(&gpu_model)
            .selected(selected_gpu_idx)
            .build();
        compute_group.add(&gpu_row);

        let storage_text: String = match &prof.boot_source {
            BootSource::InstallIso {
                target_disk_path, ..
            } => target_disk_path.clone(),
            BootSource::ExistingDisk { disk_path, .. } => disk_path.clone(),
        };
        let storage_row: adw::ActionRow = adw::ActionRow::builder().title(s.pref_storage).build();
        let storage_val: gtk4::Label = gtk4::Label::builder()
            .label(&storage_text)
            .css_classes(["dim-label"])
            .ellipsize(gtk4::pango::EllipsizeMode::Middle)
            .max_width_chars(26)
            .build();
        storage_row.add_suffix(&storage_val);
        compute_group.add(&storage_row);

        hw_page.add(&compute_group);
        dialog.add(&hw_page);

        // --- Page 2: Display & Audio ---
        let disp_page: adw::PreferencesPage = adw::PreferencesPage::builder()
            .title(s.pref_display_audio)
            .icon_name("video-display-symbolic")
            .build();

        let disp_group: adw::PreferencesGroup = adw::PreferencesGroup::new();
        let mode_list: gtk4::StringList = gtk4::StringList::new(&[s.mode_desktop, s.mode_direct]);
        let (selected_addr_opt, is_handoff): (Option<String>, bool) = gpu_options
            .get(selected_gpu_idx as usize)
            .cloned()
            .unwrap_or((None, false));
        let has_dedicated_gpu: bool = selected_addr_opt.is_some();
        let has_fallback_gpu: bool = is_handoff
            && selected_addr_opt.as_deref().is_some_and(|bdf: &str| {
                state
                    .inventory
                    .host_display_fallback_gpu(bdf, &prof.resources.extra_pci_addresses)
                    .is_some()
            });
        let must_lock_direct: bool = is_handoff && !has_fallback_gpu;
        let cur_mode_idx: u32 = if must_lock_direct
            || (has_dedicated_gpu && prof.display.mode == DisplayMode::Direct)
        {
            1
        } else {
            0
        };
        let disp_mode_row: adw::ComboRow = adw::ComboRow::builder()
            .title(s.pref_display_mode)
            .model(&mode_list)
            .selected(cur_mode_idx)
            .sensitive(has_dedicated_gpu && !must_lock_direct)
            .build();
        disp_group.add(&disp_mode_row);

        let res_strs: Vec<&str> = RESOLUTIONS
            .iter()
            .map(|entry: &(u32, u32, &str)| entry.2)
            .collect();
        let res_list: gtk4::StringList = gtk4::StringList::new(&res_strs);
        let cur_res_idx: u32 = RESOLUTIONS
            .iter()
            .position(|r: &(u32, u32, &str)| {
                r.0 == prof.display.width && r.1 == prof.display.height
            })
            .unwrap_or(1) as u32;
        let res_row: adw::ComboRow = adw::ComboRow::builder()
            .title(s.pref_resolution)
            .model(&res_list)
            .selected(cur_res_idx)
            .build();
        disp_group.add(&res_row);

        let hz_strs: Vec<&str> = REFRESH_RATES
            .iter()
            .map(|entry: &(u32, &str)| entry.1)
            .collect();
        let hz_list: gtk4::StringList = gtk4::StringList::new(&hz_strs);
        let cur_hz_idx: u32 = REFRESH_RATES
            .iter()
            .position(|r: &(u32, &str)| r.0 == prof.display.refresh_rate_hz)
            .unwrap_or(0) as u32;
        let hz_row: adw::ComboRow = adw::ComboRow::builder()
            .title(s.pref_refresh_rate)
            .model(&hz_list)
            .selected(cur_hz_idx)
            .build();
        disp_group.add(&hz_row);

        let clipboard_row: adw::SwitchRow = adw::SwitchRow::builder()
            .title(s.pref_clipboard)
            .active(prof.display.clipboard_sharing)
            .build();
        disp_group.add(&clipboard_row);
        disp_page.add(&disp_group);

        let audio_group: adw::PreferencesGroup = adw::PreferencesGroup::new();
        let audio_out_row: adw::SwitchRow = adw::SwitchRow::builder()
            .title(s.pref_audio_out)
            .active(prof.audio.output_enabled)
            .build();
        audio_group.add(&audio_out_row);

        let mic_row: adw::SwitchRow = adw::SwitchRow::builder()
            .title(s.pref_microphone)
            .active(prof.audio.microphone_enabled)
            .build();
        audio_group.add(&mic_row);
        disp_page.add(&audio_group);
        dialog.add(&disp_page);

        let autostart_row: adw::SwitchRow = adw::SwitchRow::builder()
            .title(s.pref_autostart)
            .active(prof.autostart && !is_handoff)
            .sensitive(!is_handoff)
            .build();
        let secure_boot_row: adw::SwitchRow = adw::SwitchRow::builder()
            .title(s.pref_secure_boot)
            .active(prof.resources.secure_boot)
            .build();
        let tpm2_row: adw::SwitchRow = adw::SwitchRow::builder()
            .title(s.pref_tpm2)
            .active(prof.resources.tpm2_enabled)
            .build();

        // Keep Display Mode and Autostart strictly consistent with the chosen GPU policy:
        // - Virtual Display: Desktop Mode only, Autostart allowed.
        // - Multi-GPU Secondary: Desktop or Direct Mode, Autostart allowed.
        // - Primary GPU Handoff (no fallback GPU): Direct Mode locked, Autostart disabled.
        // - Primary GPU Handoff (with fallback KMS GPU): Direct default (Desktop also allowed
        //   since GNOME resumes on the secondary GPU), Autostart disabled (avoids login DM bounce).
        {
            let mode_row_ref: adw::ComboRow = disp_mode_row.clone();
            let auto_row_ref: adw::SwitchRow = autostart_row.clone();
            let options_ref: Vec<(Option<String>, bool)> = gpu_options.clone();
            let inv_ref = std::sync::Arc::clone(&state.inventory);
            let extra_bdfs_ref: Vec<String> = prof.resources.extra_pci_addresses.clone();
            gpu_row.connect_selected_notify(move |row: &adw::ComboRow| {
                let (addr_opt, handoff): (Option<String>, bool) = options_ref
                    .get(row.selected() as usize)
                    .cloned()
                    .unwrap_or((None, false));
                if handoff {
                    let has_fallback: bool = addr_opt.as_deref().is_some_and(|bdf: &str| {
                        inv_ref
                            .host_display_fallback_gpu(bdf, &extra_bdfs_ref)
                            .is_some()
                    });
                    mode_row_ref.set_selected(1);
                    mode_row_ref.set_sensitive(has_fallback);
                    auto_row_ref.set_active(false);
                    auto_row_ref.set_sensitive(false);
                } else if addr_opt.is_some() {
                    mode_row_ref.set_sensitive(true);
                    auto_row_ref.set_sensitive(true);
                } else {
                    mode_row_ref.set_selected(0);
                    mode_row_ref.set_sensitive(false);
                    auto_row_ref.set_sensitive(true);
                }
            });
        }

        autostart_row_opt = Some(autostart_row.clone());
        secure_boot_row_opt = Some(secure_boot_row.clone());
        tpm2_row_opt = Some(tpm2_row.clone());

        profile_controls = Some(ProfileControls {
            profile_id: prof.id,
            name_entry,
            cpu_row,
            mem_row,
            gpu_row,
            gpu_options,
            disp_mode_row,
            res_row,
            hz_row,
            clipboard_row,
            audio_out_row,
            mic_row,
            autostart_row,
            secure_boot_row,
            tpm2_row,
        });
    }

    // --- Page 3: Behavior & Advanced ---
    let beh_page: adw::PreferencesPage = adw::PreferencesPage::builder()
        .title(s.pref_behavior)
        .icon_name("preferences-system-symbolic")
        .build();

    let beh_group: adw::PreferencesGroup = adw::PreferencesGroup::new();
    let close_list: gtk4::StringList =
        gtk4::StringList::new(&[s.close_keep_running, s.close_power_off, s.close_ask]);
    let cur_close_idx: u32 = match state.config.borrow().close_behavior {
        CloseBehavior::KeepRunning => 0,
        CloseBehavior::PowerOff => 1,
        CloseBehavior::Ask => 2,
    };
    let close_row: adw::ComboRow = adw::ComboRow::builder()
        .title(s.pref_close_behavior)
        .model(&close_list)
        .selected(cur_close_idx)
        .build();
    beh_group.add(&close_row);

    if let Some(ref autostart_row) = autostart_row_opt {
        beh_group.add(autostart_row);
    }

    let lang_list: gtk4::StringList = gtk4::StringList::new(&["System", "English", "日本語"]);
    let cur_lang_idx: u32 = match initial_language {
        LanguagePreference::System => 0,
        LanguagePreference::English => 1,
        LanguagePreference::Japanese => 2,
    };
    let lang_row: adw::ComboRow = adw::ComboRow::builder()
        .title(s.pref_language)
        .model(&lang_list)
        .selected(cur_lang_idx)
        .build();
    beh_group.add(&lang_row);
    beh_page.add(&beh_group);

    let adv_group: adw::PreferencesGroup = adw::PreferencesGroup::new();
    let adv_expander: adw::ExpanderRow = adw::ExpanderRow::builder().title(s.pref_advanced).build();

    if let Some(ref secure_boot_row) = secure_boot_row_opt {
        adv_expander.add_row(secure_boot_row);
    }
    if let Some(ref tpm2_row) = tpm2_row_opt {
        adv_expander.add_row(tpm2_row);
    }

    if secure_boot_row_opt.is_some() || tpm2_row_opt.is_some() {
        adv_group.add(&adv_expander);
        beh_page.add(&adv_group);
    }
    dialog.add(&beh_page);

    // Save changes cleanly when the dialog closes.
    {
        let state_ref: AppState = state.clone();
        dialog.connect_closed(move |_dlg: &adw::PreferencesDialog| {
            let new_language: LanguagePreference = match lang_row.selected() {
                1 => LanguagePreference::English,
                2 => LanguagePreference::Japanese,
                _ => LanguagePreference::System,
            };
            let language_changed: bool = new_language != initial_language;
            let mut edited_pid: Option<String> = None;
            {
                let mut cfg = state_ref.config.borrow_mut();
                cfg.close_behavior = match close_row.selected() {
                    1 => CloseBehavior::PowerOff,
                    2 => CloseBehavior::Ask,
                    _ => CloseBehavior::KeepRunning,
                };
                cfg.language = new_language;
                cfg.backend = BackendKind::Native;

                if let Some(ref pc) = profile_controls
                    && let Some(profile) = cfg.find_profile_mut(&pc.profile_id)
                {
                    edited_pid = Some(pc.profile_id.clone());
                    let trimmed: String = pc.name_entry.text().trim().to_string();
                    if !trimmed.is_empty() {
                        profile.name = trimmed.clone();
                        // Enrich icon automatically if profile was previously Unknown (e.g. raw disk).
                        if profile.detected_os == DetectedOs::Unknown {
                            let guessed: DetectedOs = detect_os_from_hint(&trimmed);
                            if guessed != DetectedOs::Unknown {
                                profile.detected_os = guessed;
                            }
                        }
                    }
                    profile.resources.cpu_count = pc.cpu_row.value().round() as u32;
                    profile.resources.memory_mib = (pc.mem_row.value().round() as u64) * 1024;
                    let (selected_gpu, primary_gpu_handoff): (Option<String>, bool) = pc
                        .gpu_options
                        .get(pc.gpu_row.selected() as usize)
                        .cloned()
                        .unwrap_or((None, false));
                    let has_gpu: bool = selected_gpu.is_some();
                    let has_fallback: bool = primary_gpu_handoff
                        && selected_gpu.as_deref().is_some_and(|bdf: &str| {
                            state_ref
                                .inventory
                                .host_display_fallback_gpu(
                                    bdf,
                                    &profile.resources.extra_pci_addresses,
                                )
                                .is_some()
                        });
                    profile.resources.gpu_pci_address = selected_gpu;
                    profile.resources.primary_gpu_handoff = primary_gpu_handoff;
                    profile.resources.secure_boot = pc.secure_boot_row.is_active();
                    profile.resources.tpm2_enabled = pc.tpm2_row.is_active();

                    profile.display.mode = if (primary_gpu_handoff && !has_fallback)
                        || (has_gpu && pc.disp_mode_row.selected() == 1)
                    {
                        DisplayMode::Direct
                    } else {
                        DisplayMode::Desktop
                    };
                    if let Some((w, h, _)) = RESOLUTIONS.get(pc.res_row.selected() as usize) {
                        profile.display.width = *w;
                        profile.display.height = *h;
                    }
                    if let Some((hz, _)) = REFRESH_RATES.get(pc.hz_row.selected() as usize) {
                        profile.display.refresh_rate_hz = *hz;
                    }
                    profile.display.clipboard_sharing = pc.clipboard_row.is_active();

                    profile.audio.output_enabled = pc.audio_out_row.is_active();
                    profile.audio.microphone_enabled = pc.mic_row.is_active();
                    profile.autostart = !primary_gpu_handoff && pc.autostart_row.is_active();
                }
            }
            state_ref.persist_config();
            on_updated(edited_pid, language_changed);
        });
    }

    dialog.present(Some(parent));
}

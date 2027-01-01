//! Minimal English / Japanese localization table for SideKernel Desktop.

use sidekernel_core::{BootStage, InstanceState, LanguagePreference};

/// Resolved UI language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    /// English.
    En,
    /// Japanese.
    Ja,
}

impl Locale {
    /// Resolves effective locale from user preference and process environment variables.
    pub fn resolve(pref: LanguagePreference) -> Self {
        match pref {
            LanguagePreference::English => Self::En,
            LanguagePreference::Japanese => Self::Ja,
            LanguagePreference::System => {
                let env_val: String = std::env::var("LC_ALL")
                    .or_else(|_| std::env::var("LC_MESSAGES"))
                    .or_else(|_| std::env::var("LANG"))
                    .unwrap_or_default();
                if env_val.starts_with("ja") {
                    Self::Ja
                } else {
                    Self::En
                }
            }
        }
    }
}

/// Static string catalog for the resolved locale.
#[derive(Debug, Clone, Copy)]
pub struct Strings {
    pub app_name: &'static str,
    pub setup_title: &'static str,
    pub os_name_label: &'static str,
    pub install_iso: &'static str,
    pub use_existing: &'static str,
    pub choose_iso: &'static str,
    pub select_iso_placeholder: &'static str,
    pub existing_disk_label: &'static str,
    pub no_unmounted_disk: &'static str,
    pub disk_target: &'static str,
    pub launch: &'static str,
    pub open_os: &'static str,
    pub cancel: &'static str,
    pub back_tooltip: &'static str,
    pub library_tooltip: &'static str,
    pub all_oses: &'static str,
    pub quit: &'static str,
    pub cpus_unit: &'static str,
    pub about_tagline: &'static str,
    pub input_grab_tooltip: &'static str,
    pub release_grab_shortcut: &'static str,
    pub set_default: &'static str,
    pub remove_os: &'static str,
    pub remove_confirm_heading: &'static str,
    pub remove_confirm_action: &'static str,
    pub force_off_confirm_heading: &'static str,
    pub close_ask_heading: &'static str,
    pub preferences: &'static str,
    pub add_os: &'static str,
    pub switch_os: &'static str,
    pub shortcuts: &'static str,
    pub about: &'static str,
    pub shut_down: &'static str,
    pub restart: &'static str,
    pub force_power_off: &'static str,
    pub fullscreen_tooltip: &'static str,
    pub display_mode_tooltip: &'static str,
    pub power_tooltip: &'static str,
    pub menu_tooltip: &'static str,
    pub direct_mode_title: &'static str,
    pub switch_to_desktop_mode: &'static str,
    pub pref_hardware: &'static str,
    pub pref_display_audio: &'static str,
    pub pref_behavior: &'static str,
    pub pref_cpus: &'static str,
    pub pref_memory_gib: &'static str,
    pub pref_gpu: &'static str,
    pub pref_storage: &'static str,
    pub pref_display_mode: &'static str,
    pub pref_resolution: &'static str,
    pub pref_refresh_rate: &'static str,
    pub pref_audio_out: &'static str,
    pub pref_microphone: &'static str,
    pub pref_clipboard: &'static str,
    pub pref_close_behavior: &'static str,
    pub pref_autostart: &'static str,
    pub pref_language: &'static str,
    pub pref_advanced: &'static str,
    pub pref_secure_boot: &'static str,
    pub pref_tpm2: &'static str,
    pub mode_desktop: &'static str,
    pub mode_direct: &'static str,
    pub close_keep_running: &'static str,
    pub close_power_off: &'static str,
    pub close_ask: &'static str,
    pub virtual_display: &'static str,
    pub lang_restart_toast: &'static str,
    pub retry: &'static str,
    pub waiting_display_title: &'static str,
    pub banner_daemon_offline: &'static str,
    pub banner_non_native: &'static str,
    pub banner_kernel_missing: &'static str,
    pub banner_firmware_missing: &'static str,
    pub banner_live_disabled: &'static str,
}

/// Returns the localized string table for `locale`.
pub fn strings(locale: Locale) -> Strings {
    match locale {
        Locale::En => Strings {
            app_name: "SideKernel",
            setup_title: "Add Operating System",
            os_name_label: "Name",
            install_iso: "Install from ISO",
            use_existing: "Use Existing Installation",
            choose_iso: "ISO Image",
            select_iso_placeholder: "Choose ISO…",
            existing_disk_label: "Disk",
            no_unmounted_disk: "No Unmounted Disk Detected",
            disk_target: "Source",
            launch: "Launch",
            open_os: "Open",
            cancel: "Cancel",
            back_tooltip: "Back",
            library_tooltip: "Installed Operating Systems",
            all_oses: "Installed OSes",
            quit: "Quit",
            cpus_unit: "CPUs",
            about_tagline: "Two kernels. One machine. No reboot.",
            input_grab_tooltip: "Keyboard Capture (Ctrl+Alt to release)",
            release_grab_shortcut: "Release Keyboard Capture",
            set_default: "Set as Default",
            remove_os: "Remove…",
            remove_confirm_heading: "Remove Operating System?",
            remove_confirm_action: "Remove",
            force_off_confirm_heading: "Force Power Off?",
            close_ask_heading: "Operating System Is Running",
            preferences: "Preferences",
            add_os: "Add OS…",
            switch_os: "Switch OS",
            shortcuts: "Keyboard Shortcuts",
            about: "About SideKernel",
            shut_down: "Shut Down",
            restart: "Restart",
            force_power_off: "Force Power Off",
            fullscreen_tooltip: "Toggle Fullscreen",
            display_mode_tooltip: "Switch Display Mode",
            power_tooltip: "Power",
            menu_tooltip: "Main Menu",
            direct_mode_title: "Output Active on Dedicated Display",
            switch_to_desktop_mode: "Switch to Desktop Mode",
            pref_hardware: "Hardware",
            pref_display_audio: "Display & Audio",
            pref_behavior: "Behavior",
            pref_cpus: "CPUs",
            pref_memory_gib: "Memory (GiB)",
            pref_gpu: "GPU",
            pref_storage: "Storage",
            pref_display_mode: "Display Mode",
            pref_resolution: "Resolution",
            pref_refresh_rate: "Refresh Rate",
            pref_audio_out: "Audio Output",
            pref_microphone: "Microphone",
            pref_clipboard: "Clipboard Sharing",
            pref_close_behavior: "When Window Closes",
            pref_autostart: "Autostart",
            pref_language: "Language",
            pref_advanced: "Advanced",
            pref_secure_boot: "Secure Boot",
            pref_tpm2: "TPM 2.0",
            mode_desktop: "Desktop Mode",
            mode_direct: "Direct Mode",
            close_keep_running: "Keep Running",
            close_power_off: "Power Off",
            close_ask: "Ask",
            virtual_display: "Virtual Display",
            lang_restart_toast: "Restart SideKernel to apply language change",
            retry: "Retry",
            waiting_display_title: "Waiting for Display",
            banner_daemon_offline: "sidekerneld is not running",
            banner_non_native: "sidekerneld requires Native backend",
            banner_kernel_missing: "/dev/sidekernel is not loaded",
            banner_firmware_missing: "Firmware bundle missing",
            banner_live_disabled: "Live hardware execution disabled in sidekerneld",
        },
        Locale::Ja => Strings {
            app_name: "SideKernel",
            setup_title: "OS を追加",
            os_name_label: "名前",
            install_iso: "ISO からインストール",
            use_existing: "既存のインストールを使用",
            choose_iso: "ISO イメージ",
            select_iso_placeholder: "ISO を選択…",
            existing_disk_label: "ディスク",
            no_unmounted_disk: "未マウントのディスクなし",
            disk_target: "インストール元",
            launch: "起動",
            open_os: "開く",
            cancel: "キャンセル",
            back_tooltip: "戻る",
            library_tooltip: "インストール済み OS",
            all_oses: "インストール済み OS",
            quit: "終了",
            cpus_unit: "CPU",
            about_tagline: "2 つのカーネル。1 台のマシン。再起動なし。",
            input_grab_tooltip: "キーボード入力キャプチャ (Ctrl+Alt で解除)",
            release_grab_shortcut: "キーボード入力キャプチャ解除",
            set_default: "デフォルトに設定",
            remove_os: "削除…",
            remove_confirm_heading: "この OS エントリを削除しますか?",
            remove_confirm_action: "削除",
            force_off_confirm_heading: "強制終了しますか?",
            close_ask_heading: "OS が実行中です",
            preferences: "設定",
            add_os: "OS を追加…",
            switch_os: "OS を切り替え",
            shortcuts: "キーボードショートカット",
            about: "SideKernel について",
            shut_down: "シャットダウン",
            restart: "再起動",
            force_power_off: "強制終了",
            fullscreen_tooltip: "フルスクリーン切り替え",
            display_mode_tooltip: "表示モード切り替え",
            power_tooltip: "電源",
            menu_tooltip: "メインメニュー",
            direct_mode_title: "専用ディスプレイに出力中",
            switch_to_desktop_mode: "デスクトップモードへ切り替え",
            pref_hardware: "ハードウェア",
            pref_display_audio: "表示・オーディオ",
            pref_behavior: "動作",
            pref_cpus: "CPU 数",
            pref_memory_gib: "メモリ (GiB)",
            pref_gpu: "GPU",
            pref_storage: "ストレージ",
            pref_display_mode: "表示モード",
            pref_resolution: "解像度",
            pref_refresh_rate: "リフレッシュレート",
            pref_audio_out: "オーディオ出力",
            pref_microphone: "マイク",
            pref_clipboard: "クリップボード共有",
            pref_close_behavior: "ウィンドウを閉じたとき",
            pref_autostart: "自動起動",
            pref_language: "言語",
            pref_advanced: "詳細設定",
            pref_secure_boot: "セキュアブート",
            pref_tpm2: "TPM 2.0",
            mode_desktop: "デスクトップモード",
            mode_direct: "ダイレクトモード",
            close_keep_running: "バックグラウンドで継続",
            close_power_off: "電源オフ",
            close_ask: "毎回確認",
            virtual_display: "仮想ディスプレイ",
            lang_restart_toast: "言語変更は次回起動時に反映されます",
            retry: "再接続",
            waiting_display_title: "映像を待機中",
            banner_daemon_offline: "sidekerneld が起動していません",
            banner_non_native: "sidekerneld が Native バックエンドではありません",
            banner_kernel_missing: "/dev/sidekernel が未ロードです",
            banner_firmware_missing: "ファームウェアが見つかりません",
            banner_live_disabled: "sidekerneld のハードウェア実行が無効です",
        },
    }
}

/// Returns a concise localized label for a boot stage.
pub fn boot_stage_label(locale: Locale, stage: BootStage) -> &'static str {
    match (locale, stage) {
        (Locale::En, BootStage::AllocatingResources) => "Allocating resources…",
        (Locale::En, BootStage::InitializingFirmware) => "Starting firmware…",
        (Locale::En, BootStage::StartingKernel) => "Starting OS…",
        (Locale::En, BootStage::ConnectingDisplay) => "Connecting display…",
        (Locale::En, BootStage::Ready) => "Ready",
        (Locale::Ja, BootStage::AllocatingResources) => "リソースを確保しています…",
        (Locale::Ja, BootStage::InitializingFirmware) => "ファームウェアを初期化しています…",
        (Locale::Ja, BootStage::StartingKernel) => "OS を起動しています…",
        (Locale::Ja, BootStage::ConnectingDisplay) => "ディスプレイを接続しています…",
        (Locale::Ja, BootStage::Ready) => "起動完了",
    }
}

/// Returns a concise localized label for an instance state.
pub fn state_label(locale: Locale, state: InstanceState) -> &'static str {
    match (locale, state) {
        (Locale::En, InstanceState::Stopped) => "Stopped",
        (Locale::En, InstanceState::Starting) => "Starting",
        (Locale::En, InstanceState::Running) => "Running",
        (Locale::En, InstanceState::Paused) => "Paused",
        (Locale::En, InstanceState::Stopping) => "Stopping",
        (Locale::En, InstanceState::Failed) => "Error",
        (Locale::Ja, InstanceState::Stopped) => "停止",
        (Locale::Ja, InstanceState::Starting) => "起動中",
        (Locale::Ja, InstanceState::Running) => "実行中",
        (Locale::Ja, InstanceState::Paused) => "一時停止",
        (Locale::Ja, InstanceState::Stopping) => "終了中",
        (Locale::Ja, InstanceState::Failed) => "エラー",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localized_tables_have_no_empty_labels_or_fullwidth_parens() {
        for loc in [Locale::En, Locale::Ja] {
            let s: Strings = strings(loc);
            let fields: [&str; 29] = [
                s.app_name,
                s.setup_title,
                s.launch,
                s.open_os,
                s.all_oses,
                s.quit,
                s.cpus_unit,
                s.about_tagline,
                s.input_grab_tooltip,
                s.release_grab_shortcut,
                s.set_default,
                s.remove_os,
                s.remove_confirm_heading,
                s.force_off_confirm_heading,
                s.close_ask_heading,
                s.preferences,
                s.shortcuts,
                s.pref_memory_gib,
                s.lang_restart_toast,
                s.mode_desktop,
                s.mode_direct,
                s.close_keep_running,
                s.close_power_off,
                s.retry,
                s.waiting_display_title,
                s.banner_daemon_offline,
                s.banner_kernel_missing,
                s.banner_firmware_missing,
                s.banner_live_disabled,
            ];
            for field in fields {
                assert!(!field.is_empty());
                assert!(!field.contains('（') && !field.contains('）'));
            }
        }
    }
}

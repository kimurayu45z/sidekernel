//! Compact hardware resource tags (`CPU`, `RAM`, `GPU`) shared by Setup and Library views.
//!
//! Renders discrete, content-fitted badges rather than middot-concatenated strings or stretched
//! pill bars.

use gtk4::prelude::*;
use sidekernel_core::{GpuDevice, ResourceAllocation};

use crate::i18n::Strings;
use crate::state::AppState;

/// Three discrete hardware specification labels (`CPU`, `RAM`, `GPU`).
#[derive(Clone)]
pub struct HwSpecTags {
    pub container: gtk4::Box,
    cpu_label: gtk4::Label,
    mem_label: gtk4::Label,
    gpu_label: gtk4::Label,
}

impl HwSpecTags {
    /// Constructs a compact horizontal row of hardware resource tags.
    pub fn new(rec: &ResourceAllocation, state: &AppState, s: Strings) -> Self {
        let container: gtk4::Box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        container.set_valign(gtk4::Align::Center);

        let (cpu_text, mem_text, gpu_text): (String, String, String) =
            format_hw_parts(rec, state, s);

        let cpu_label: gtk4::Label = gtk4::Label::builder()
            .label(&cpu_text)
            .css_classes(["spec-tag", "numeric"])
            .build();
        let mem_label: gtk4::Label = gtk4::Label::builder()
            .label(&mem_text)
            .css_classes(["spec-tag", "numeric"])
            .build();
        let gpu_label: gtk4::Label = gtk4::Label::builder()
            .label(&gpu_text)
            .ellipsize(gtk4::pango::EllipsizeMode::End)
            .css_classes(["spec-tag"])
            .build();

        container.append(&cpu_label);
        container.append(&mem_label);
        container.append(&gpu_label);

        Self {
            container,
            cpu_label,
            mem_label,
            gpu_label,
        }
    }

    /// Updates all three tags in place when the detected OS or allocation changes.
    pub fn update(&self, rec: &ResourceAllocation, state: &AppState, s: Strings) {
        let (cpu_text, mem_text, gpu_text): (String, String, String) =
            format_hw_parts(rec, state, s);
        self.cpu_label.set_label(&cpu_text);
        self.mem_label.set_label(&mem_text);
        self.gpu_label.set_label(&gpu_text);
    }
}

fn format_hw_parts(
    rec: &ResourceAllocation,
    state: &AppState,
    s: Strings,
) -> (String, String, String) {
    let cpu_text: String = format!("{} {}", rec.cpu_count, s.cpus_unit);
    let mem_text: String = format!("{} GiB", rec.memory_mib / 1024);
    let gpu_text: String = match &rec.gpu_pci_address {
        Some(addr) => {
            let vendor: String = state
                .inventory
                .gpus
                .iter()
                .find(|g: &&GpuDevice| &g.pci_address == addr)
                .map(|g: &GpuDevice| g.vendor_name.clone())
                .unwrap_or_else(|| addr.clone());
            if rec.primary_gpu_handoff {
                format!("{vendor} ({})", s.handoff_tag)
            } else {
                vendor
            }
        }
        None => s.virtual_display.to_string(),
    };
    (cpu_text, mem_text, gpu_text)
}

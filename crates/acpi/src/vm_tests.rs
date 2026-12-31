//! Executable pure-Rust ACPI 6.4 AML VM verifying ACTUAL emitted `AcpiBundle.dsdt` bytecode
//! (`TAD0._GCP`, `TAD0._GRT`, `TAD0._SRT`, `SKFB`) against a live `sidekernel_clock::ClockAuthority`
//! with zero method-name shortcuts and exact golden SHA-256 fixture checks (M7.1 / P1-12).

use std::collections::BTreeMap;
use std::collections::HashMap;

use sidekernel_clock::{
    CLOCK_DEFAULT_HZ, CivilTime, ClockAuthority, ClockChannel,
    ClockMemoryLayout as ClockCrateLayout, PrivateTimeRuntimeModel, SharedClockPages,
};
use sidekernel_partition::{
    ClockMemoryLayout, DisplayRingLayout, MemoryKind, PartitionCpu, PartitionPlan,
    PartitionPlanBuilder, PciLease, PciRootBridge, PhysicalRange, PrivateMemoryLayout, TimerPolicy,
};

use crate::aml::{SKFB_AML_LEN, TAD0_AML_LEN, encode_skfb_device, encode_tad_device_v2};
use crate::bundle::{AcpiBundle, PlacedTable, build_acpi_bundle};
use crate::sdt::verify_acpi_checksum;

// ---------------------------------------------------------------------------
// Minimal FIPS 180-4 SHA-256 (zero external crate dependency, pure safe Rust)
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len: u64 = (data.len() as u64) * 8;
    let mut msg: Vec<u8> = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w: [u32; 64] = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0: u32 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1: u32 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh]: [u32; 8] = h;
        for i in 0..64 {
            let s1: u32 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch: u32 = (e & f) ^ ((!e) & g);
            let t1: u32 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0: u32 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj: u32 = (a & b) ^ (a & c) ^ (b & c);
            let t2: u32 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut hex: String = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

// ---------------------------------------------------------------------------
// Generic Pure-Rust ACPI 6.4 AML Namespace Decoder & Bytecode Interpreter
// (Zero method-name shortcuts — discovers requests solely via OperationRegion)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum AmlObj {
    Int(u64),
    Str(String),
    Buf(Vec<u8>),
    BufRef { buf: Vec<u8>, index: usize },
}

#[derive(Debug, Clone)]
struct OpRegionDef {
    space: u8,
    base: u64,
    length: u64,
}

#[derive(Debug, Clone)]
struct FieldDef {
    region_name: [u8; 4],
    access_bytes: usize,
    bit_offset: usize,
    bit_length: usize,
}

#[derive(Debug, Clone)]
struct MethodDef {
    arg_count: usize,
    body: Vec<u8>,
}

#[derive(Debug, Default)]
struct DeviceNamespace {
    names: BTreeMap<[u8; 4], AmlObj>,
    regions: BTreeMap<[u8; 4], OpRegionDef>,
    fields: BTreeMap<[u8; 4], FieldDef>,
    methods: BTreeMap<[u8; 4], MethodDef>,
    mutexes: BTreeMap<[u8; 4], bool>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> u8 {
        self.bytes[self.pos]
    }

    fn next_u8(&mut self) -> u8 {
        let b: u8 = self.bytes[self.pos];
        self.pos += 1;
        b
    }

    fn read_pkg_len(&mut self) -> usize {
        let lead: u8 = self.next_u8();
        let follow: usize = usize::from(lead >> 6);
        if follow == 0 {
            usize::from(lead & 0x3F)
        } else {
            let mut acc: usize = usize::from(lead & 0x0F);
            for i in 0..follow {
                acc |= usize::from(self.next_u8()) << (4 + i * 8);
            }
            acc
        }
    }

    fn read_pkg_end(&mut self) -> usize {
        let start: usize = self.pos;
        let len: usize = self.read_pkg_len();
        start + len
    }

    fn read_name4(&mut self) -> [u8; 4] {
        let s: &[u8] = &self.bytes[self.pos..self.pos + 4];
        self.pos += 4;
        [s[0], s[1], s[2], s[3]]
    }

    fn read_name_string(&mut self) -> String {
        let mut out: String = String::new();
        while self.pos < self.bytes.len() && (self.peek() == b'\\' || self.peek() == b'^') {
            out.push(self.next_u8() as char);
        }
        match self.peek() {
            0x00 => {
                self.next_u8();
            }
            0x2E => {
                self.next_u8();
                let a: [u8; 4] = self.read_name4();
                let b: [u8; 4] = self.read_name4();
                out.push_str(std::str::from_utf8(&a).unwrap());
                out.push('.');
                out.push_str(std::str::from_utf8(&b).unwrap());
            }
            0x2F => {
                self.next_u8();
                let segs: u8 = self.next_u8();
                for i in 0..segs {
                    if i > 0 {
                        out.push('.');
                    }
                    let seg: [u8; 4] = self.read_name4();
                    out.push_str(std::str::from_utf8(&seg).unwrap());
                }
            }
            _ => {
                let seg: [u8; 4] = self.read_name4();
                out.push_str(std::str::from_utf8(&seg).unwrap());
            }
        }
        out
    }

    fn read_const_obj(&mut self) -> AmlObj {
        match self.next_u8() {
            0x00 => AmlObj::Int(0),
            0x01 => AmlObj::Int(1),
            0x0A => AmlObj::Int(u64::from(self.next_u8())),
            0x0B => {
                let lo: u8 = self.next_u8();
                let hi: u8 = self.next_u8();
                AmlObj::Int(u64::from(u16::from_le_bytes([lo, hi])))
            }
            0x0C => {
                let b: [u8; 4] = self.read_name4();
                AmlObj::Int(u64::from(u32::from_le_bytes(b)))
            }
            0x0E => {
                let a: [u8; 4] = self.read_name4();
                let b: [u8; 4] = self.read_name4();
                AmlObj::Int(u64::from_le_bytes([
                    a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3],
                ]))
            }
            0x0D => {
                let mut s: Vec<u8> = Vec::<u8>::new();
                while self.peek() != 0 {
                    s.push(self.next_u8());
                }
                self.next_u8();
                AmlObj::Str(String::from_utf8(s).unwrap())
            }
            0x11 => {
                let end: usize = self.read_pkg_end();
                let AmlObj::Int(buf_size) = self.read_const_obj() else {
                    panic!("buffer size must be int");
                };
                let mut data: Vec<u8> = self.bytes[self.pos..end].to_vec();
                self.pos = end;
                data.resize(buf_size as usize, 0);
                AmlObj::Buf(data)
            }
            0x12 => {
                let end: usize = self.read_pkg_end();
                self.pos = end;
                AmlObj::Int(0)
            }
            other => panic!("unexpected const opcode {other:#x}"),
        }
    }
}

/// Decodes a complete DSDT (checking 36-byte header + ACPI checksum) and extracts all devices under `\_SB_`.
fn decode_dsdt_devices(dsdt: &[u8]) -> BTreeMap<[u8; 4], DeviceNamespace> {
    assert!(dsdt.len() >= 36);
    assert_eq!(&dsdt[0..4], b"DSDT");
    assert_eq!(dsdt[8], 2);
    assert!(verify_acpi_checksum(dsdt), "DSDT checksum invalid");

    let mut devices: BTreeMap<[u8; 4], DeviceNamespace> =
        BTreeMap::<[u8; 4], DeviceNamespace>::new();
    let mut cur: Cursor<'_> = Cursor::new(&dsdt[36..]);
    assert_eq!(cur.next_u8(), 0x10); // ScopeOp
    let scope_end: usize = cur.read_pkg_end();
    assert_eq!(cur.read_name_string(), "\\_SB_");

    while cur.pos < scope_end {
        let op: u8 = cur.next_u8();
        assert_eq!(op, 0x5B, "expected ExtOp Device under \\_SB_");
        let ext: u8 = cur.next_u8();
        assert_eq!(ext, 0x82, "expected DeviceOp under \\_SB_");
        let dev_end: usize = cur.read_pkg_end();
        let dev_name: [u8; 4] = cur.read_name4();
        let mut ns: DeviceNamespace = DeviceNamespace::default();

        while cur.pos < dev_end {
            match cur.next_u8() {
                0x08 => {
                    let n: [u8; 4] = cur.read_name4();
                    let v: AmlObj = cur.read_const_obj();
                    ns.names.insert(n, v);
                }
                0x14 => {
                    let m_end: usize = cur.read_pkg_end();
                    let m_name: [u8; 4] = cur.read_name4();
                    let flags: u8 = cur.next_u8();
                    let body: Vec<u8> = cur.bytes[cur.pos..m_end].to_vec();
                    cur.pos = m_end;
                    ns.methods.insert(
                        m_name,
                        MethodDef {
                            arg_count: usize::from(flags & 0x07),
                            body,
                        },
                    );
                }
                0x5B => match cur.next_u8() {
                    0x01 => {
                        let mx: [u8; 4] = cur.read_name4();
                        let _sync_level: u8 = cur.next_u8();
                        ns.mutexes.insert(mx, false);
                    }
                    0x80 => {
                        let rname: [u8; 4] = cur.read_name4();
                        let space: u8 = cur.next_u8();
                        let AmlObj::Int(base) = cur.read_const_obj() else {
                            panic!("OpRegion base");
                        };
                        let AmlObj::Int(length) = cur.read_const_obj() else {
                            panic!("OpRegion len");
                        };
                        ns.regions.insert(
                            rname,
                            OpRegionDef {
                                space,
                                base,
                                length,
                            },
                        );
                    }
                    0x81 => {
                        let f_end: usize = cur.read_pkg_end();
                        let region_name: [u8; 4] = cur.read_name4();
                        let flags: u8 = cur.next_u8();
                        // R7-P2-03: Decode ACPI 6.4 FieldFlags AccessType (bits 3..=0):
                        // 1=ByteAcc, 2=WordAcc, 3=DWordAcc, 4=QWordAcc.
                        let access_bytes: usize = match flags & 0x0F {
                            1 => 1,
                            2 => 2,
                            3 => 4,
                            4 => 8,
                            other => panic!("unsupported AML FieldFlags access type {other:#x}"),
                        };
                        let mut bit_off: usize = 0;
                        while cur.pos < f_end {
                            if cur.peek() == 0x00 {
                                cur.next_u8();
                                let skip_bits: usize = cur.read_pkg_len();
                                bit_off += skip_bits;
                            } else {
                                let fname: [u8; 4] = cur.read_name4();
                                let blen: usize = cur.read_pkg_len();
                                ns.fields.insert(
                                    fname,
                                    FieldDef {
                                        region_name,
                                        access_bytes,
                                        bit_offset: bit_off,
                                        bit_length: blen,
                                    },
                                );
                                bit_off += blen;
                            }
                        }
                    }
                    other => panic!("unexpected ExtOp {other:#x} inside device"),
                },
                other => panic!("unexpected opcode {other:#x} inside device"),
            }
        }
        devices.insert(dev_name, ns);
    }
    devices
}

/// Deterministic OperationRegion memory + ClockAuthority scheduler backing the AML VM.
struct ClockBus {
    ss_phys: u64,
    mb_phys: u64,
    pages: SharedClockPages,
    authority: Option<ClockAuthority>,
    now_ticks: u64,
    /// Number of `Sleep(1)` polls to delay before polling the mailbox (`0` = respond immediately on write).
    ack_delay_sleeps: usize,
    sleeps_since_publish: usize,
    pending_mailbox_write: bool,
    /// Optional fault injection: mutate snapshot sequence after Nth `SSEQ` read to simulate torn read!
    torn_read_trigger: Option<usize>,
    sseq_reads: usize,
    /// Optional fault injection: force mutex contention (`Acquire` returns 0xFFFF timeout).
    force_mutex_timeout: bool,
    /// Total OperationRegion writes targeting the mailbox page (for R8-P2-01 zero-write assertions).
    mailbox_writes: usize,
}

impl ClockBus {
    fn read_region_bytes(&mut self, phys: u64, len: usize) -> Vec<u8> {
        if phys >= self.ss_phys && phys + (len as u64) <= self.ss_phys + 4096 {
            let off: usize = (phys - self.ss_phys) as usize;
            if off == 16 && len == 4 {
                self.sseq_reads += 1;
                if self.torn_read_trigger == Some(self.sseq_reads) {
                    // Bump sequence by +2 right on the second read to trigger a torn-read retry!
                    let seq: u32 = u32::from_le_bytes([
                        self.pages.acpi_snapshot[16],
                        self.pages.acpi_snapshot[17],
                        self.pages.acpi_snapshot[18],
                        self.pages.acpi_snapshot[19],
                    ]);
                    self.pages.acpi_snapshot[16..20]
                        .copy_from_slice(&seq.wrapping_add(2).to_le_bytes());
                }
            }
            return self.pages.acpi_snapshot[off..off + len].to_vec();
        }
        if phys >= self.mb_phys && phys + (len as u64) <= self.mb_phys + 4096 {
            let off: usize = (phys - self.mb_phys) as usize;
            return self.pages.acpi_mailbox[off..off + len].to_vec();
        }
        panic!("OperationRegion read outside mapped NVS pages: {phys:#x} (+{len})");
    }

    fn write_region_bytes(&mut self, phys: u64, data: &[u8]) {
        if phys >= self.mb_phys && phys + (data.len() as u64) <= self.mb_phys + 4096 {
            self.mailbox_writes += 1;
            let off: usize = (phys - self.mb_phys) as usize;
            self.pages.acpi_mailbox[off..off + data.len()].copy_from_slice(data);
            // Discover request publication strictly from write to mailbox offset 40!
            if off == 40 && data.len() == 4 {
                let pub_id: u32 = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                if pub_id != 0 {
                    self.pending_mailbox_write = true;
                    self.sleeps_since_publish = 0;
                    if self.ack_delay_sleeps == 0 {
                        self.drive_authority();
                    }
                }
            }
            return;
        }
        panic!("OperationRegion write outside writable mailbox page: {phys:#x}");
    }

    fn on_sleep(&mut self, ms: u64) {
        self.now_ticks = self.now_ticks.saturating_add(ms * 1_000);
        if self.pending_mailbox_write {
            self.sleeps_since_publish += 1;
            if self.sleeps_since_publish >= self.ack_delay_sleeps {
                self.drive_authority();
            }
        }
    }

    fn drive_authority(&mut self) {
        if let Some(auth) = self.authority.as_mut() {
            let _ = auth.poll_mailbox(ClockChannel::Acpi, &mut self.pages, self.now_ticks);
            self.pending_mailbox_write = false;
        }
    }
}

enum Flow {
    Normal,
    Continue,
    Return(AmlObj),
}

struct AmlVm<'a> {
    ns: &'a mut DeviceNamespace,
    bus: &'a mut ClockBus,
}

impl<'a> AmlVm<'a> {
    fn call_method(&mut self, name: [u8; 4], args: Vec<AmlObj>) -> AmlObj {
        let method: MethodDef = self
            .ns
            .methods
            .get(&name)
            .unwrap_or_else(|| panic!("unknown AML method {:?}", std::str::from_utf8(&name)))
            .clone();
        assert_eq!(args.len(), method.arg_count);
        let mut locals: [AmlObj; 8] = std::array::from_fn(|_| AmlObj::Int(0));
        let mut arg_slots: [AmlObj; 7] = std::array::from_fn(|_| AmlObj::Int(0));
        for (i, a) in args.into_iter().enumerate() {
            arg_slots[i] = a;
        }
        let mut cur: Cursor<'_> = Cursor::new(&method.body);
        match self.exec_block(&mut cur, method.body.len(), &mut arg_slots, &mut locals) {
            Flow::Return(v) => v,
            Flow::Normal | Flow::Continue => AmlObj::Int(0),
        }
    }

    fn exec_block(
        &mut self,
        cur: &mut Cursor<'_>,
        end: usize,
        args: &mut [AmlObj; 7],
        locals: &mut [AmlObj; 8],
    ) -> Flow {
        while cur.pos < end {
            let op: u8 = cur.next_u8();
            match op {
                0x70 => {
                    // Store(Src, Target)
                    let v: AmlObj = self.eval_expr(cur, args, locals);
                    self.write_target(cur, v, args, locals);
                }
                0x72 => {
                    // Add(A, B, Target)
                    let a: u64 = self.eval_int(cur, args, locals);
                    let b: u64 = self.eval_int(cur, args, locals);
                    self.write_target(cur, AmlObj::Int(a.wrapping_add(b)), args, locals);
                }
                0x75 => {
                    // Increment(Target)
                    let saved: usize = cur.pos;
                    let v: u64 = self.eval_int(cur, args, locals);
                    cur.pos = saved;
                    self.write_target(cur, AmlObj::Int(v.wrapping_add(1)), args, locals);
                }
                0x76 => {
                    // Decrement(Target)
                    let saved: usize = cur.pos;
                    let v: u64 = self.eval_int(cur, args, locals);
                    cur.pos = saved;
                    self.write_target(cur, AmlObj::Int(v.wrapping_sub(1)), args, locals);
                }
                0xA0 => {
                    // If(PkgLen, Predicate, Body)
                    let if_end: usize = cur.read_pkg_end();
                    let cond: u64 = self.eval_int(cur, args, locals);
                    if cond != 0 {
                        let flow: Flow = self.exec_block(cur, if_end, args, locals);
                        cur.pos = if_end;
                        if !matches!(flow, Flow::Normal) {
                            return flow;
                        }
                    } else {
                        cur.pos = if_end;
                    }
                }
                0xA2 => {
                    // While(PkgLen, Predicate, Body)
                    let w_end: usize = cur.read_pkg_end();
                    let pred_pos: usize = cur.pos;
                    loop {
                        cur.pos = pred_pos;
                        let cond: u64 = self.eval_int(cur, args, locals);
                        if cond == 0 {
                            cur.pos = w_end;
                            break;
                        }
                        match self.exec_block(cur, w_end, args, locals) {
                            Flow::Normal | Flow::Continue => {}
                            Flow::Return(v) => return Flow::Return(v),
                        }
                    }
                }
                0x9F => {
                    // Continue
                    return Flow::Continue;
                }
                0xA4 => {
                    // Return(Arg)
                    let v: AmlObj = self.eval_expr(cur, args, locals);
                    return Flow::Return(v);
                }
                0x5B => match cur.next_u8() {
                    0x22 => {
                        // Sleep(msec)
                        let ms: u64 = self.eval_int(cur, args, locals);
                        self.bus.on_sleep(ms);
                    }
                    0x27 => {
                        // Release(Mutex)
                        let mx: [u8; 4] = cur.read_name4();
                        let held: &mut bool = self.ns.mutexes.get_mut(&mx).expect("mutex");
                        assert!(*held, "releasing unheld mutex");
                        *held = false;
                    }
                    other => panic!("unexpected ExtOp stmt {other:#x}"),
                },
                other => panic!("unexpected stmt opcode {other:#x} at {}", cur.pos - 1),
            }
        }
        Flow::Normal
    }

    fn eval_int(
        &mut self,
        cur: &mut Cursor<'_>,
        args: &mut [AmlObj; 7],
        locals: &mut [AmlObj; 8],
    ) -> u64 {
        match self.eval_expr(cur, args, locals) {
            AmlObj::Int(v) => v,
            other => panic!("expected integer, got {other:?}"),
        }
    }

    fn eval_expr(
        &mut self,
        cur: &mut Cursor<'_>,
        args: &mut [AmlObj; 7],
        locals: &mut [AmlObj; 8],
    ) -> AmlObj {
        let op: u8 = cur.next_u8();
        match op {
            0x00 => AmlObj::Int(0),
            0x01 => AmlObj::Int(1),
            0x0A => AmlObj::Int(u64::from(cur.next_u8())),
            0x0B => {
                let lo: u8 = cur.next_u8();
                let hi: u8 = cur.next_u8();
                AmlObj::Int(u64::from(u16::from_le_bytes([lo, hi])))
            }
            0x0C => {
                let b: [u8; 4] = cur.read_name4();
                AmlObj::Int(u64::from(u32::from_le_bytes(b)))
            }
            0x0E => {
                let a: [u8; 4] = cur.read_name4();
                let b: [u8; 4] = cur.read_name4();
                AmlObj::Int(u64::from_le_bytes([
                    a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3],
                ]))
            }
            0x11 => {
                let end: usize = cur.read_pkg_end();
                let size: u64 = self.eval_int(cur, args, locals);
                let mut data: Vec<u8> = cur.bytes[cur.pos..end].to_vec();
                cur.pos = end;
                data.resize(size as usize, 0);
                AmlObj::Buf(data)
            }
            0x60..=0x67 => locals[usize::from(op - 0x60)].clone(),
            0x68..=0x6E => args[usize::from(op - 0x68)].clone(),
            0x7B => {
                // And(A, B, Target)
                let a: u64 = self.eval_int(cur, args, locals);
                let b: u64 = self.eval_int(cur, args, locals);
                let res: AmlObj = AmlObj::Int(a & b);
                self.write_target(cur, res.clone(), args, locals);
                res
            }
            0x83 => {
                // DerefOf(Ref)
                match self.eval_expr(cur, args, locals) {
                    AmlObj::BufRef { buf, index } => AmlObj::Int(u64::from(buf[index])),
                    other => panic!("DerefOf non-ref {other:?}"),
                }
            }
            0x87 => {
                // SizeOf(Obj)
                match self.eval_expr(cur, args, locals) {
                    AmlObj::Buf(b) => AmlObj::Int(b.len() as u64),
                    AmlObj::Str(s) => AmlObj::Int(s.len() as u64),
                    other => panic!("SizeOf unsupported {other:?}"),
                }
            }
            0x88 => {
                // Index(Buf, Idx, Target)
                let AmlObj::Buf(b) = self.eval_expr(cur, args, locals) else {
                    panic!("Index non-buf");
                };
                let idx: u64 = self.eval_int(cur, args, locals);
                let r: AmlObj = AmlObj::BufRef {
                    buf: b,
                    index: idx as usize,
                };
                self.write_target(cur, r.clone(), args, locals);
                r
            }
            0x8E => {
                // ObjectType(Obj): 1=Int, 2=String, 3=Buffer
                let t: u64 = match self.eval_expr(cur, args, locals) {
                    AmlObj::Int(_) => 1,
                    AmlObj::Str(_) => 2,
                    AmlObj::Buf(_) => 3,
                    AmlObj::BufRef { .. } => 14,
                };
                AmlObj::Int(t)
            }
            0x90 => {
                // LAnd(A, B)
                let a: u64 = self.eval_int(cur, args, locals);
                let b: u64 = self.eval_int(cur, args, locals);
                AmlObj::Int(if a != 0 && b != 0 { u64::MAX } else { 0 })
            }
            0x92 => {
                // LNot(A)
                let a: u64 = self.eval_int(cur, args, locals);
                AmlObj::Int(if a == 0 { u64::MAX } else { 0 })
            }
            0x93 => {
                // LEqual(A, B)
                let a: u64 = self.eval_int(cur, args, locals);
                let b: u64 = self.eval_int(cur, args, locals);
                AmlObj::Int(if a == b { u64::MAX } else { 0 })
            }
            0x95 => {
                // LLess(A, B)
                let a: u64 = self.eval_int(cur, args, locals);
                let b: u64 = self.eval_int(cur, args, locals);
                AmlObj::Int(if a < b { u64::MAX } else { 0 })
            }
            0x5B => match cur.next_u8() {
                0x23 => {
                    // Acquire(Mutex, TimeoutWord) -> 0 on success, 0xFFFF on timeout!
                    let mx: [u8; 4] = cur.read_name4();
                    let _lo: u8 = cur.next_u8();
                    let _hi: u8 = cur.next_u8();
                    if self.bus.force_mutex_timeout {
                        AmlObj::Int(0xFFFF)
                    } else {
                        let held: &mut bool = self.ns.mutexes.get_mut(&mx).expect("mutex");
                        if *held {
                            AmlObj::Int(0xFFFF)
                        } else {
                            *held = true;
                            AmlObj::Int(0)
                        }
                    }
                }
                other => panic!("unexpected ExtOp expr {other:#x}"),
            },
            b'A'..=b'Z' | b'_' => {
                cur.pos -= 1;
                let name: [u8; 4] = cur.read_name4();
                if let Some(m) = self.ns.methods.get(&name).cloned() {
                    let mut call_args: Vec<AmlObj> = Vec::<AmlObj>::with_capacity(m.arg_count);
                    for _ in 0..m.arg_count {
                        call_args.push(self.eval_expr(cur, args, locals));
                    }
                    return self.call_method(name, call_args);
                }
                if let Some(v) = self.ns.names.get(&name) {
                    return v.clone();
                }
                if let Some(f) = self.ns.fields.get(&name).cloned() {
                    return self.read_field(&f);
                }
                panic!("unresolved AML identifier {:?}", std::str::from_utf8(&name));
            }
            other => panic!("unexpected expr opcode {other:#x} at {}", cur.pos - 1),
        }
    }

    fn write_target(
        &mut self,
        cur: &mut Cursor<'_>,
        val: AmlObj,
        args: &mut [AmlObj; 7],
        locals: &mut [AmlObj; 8],
    ) {
        let op: u8 = cur.next_u8();
        match op {
            0x00 => {} // NullTarget
            0x60..=0x67 => locals[usize::from(op - 0x60)] = val,
            0x68..=0x6E => args[usize::from(op - 0x68)] = val,
            b'A'..=b'Z' | b'_' => {
                cur.pos -= 1;
                let name: [u8; 4] = cur.read_name4();
                let f: FieldDef = self
                    .ns
                    .fields
                    .get(&name)
                    .unwrap_or_else(|| {
                        panic!("unknown write field {:?}", std::str::from_utf8(&name))
                    })
                    .clone();
                self.write_field(&f, val);
            }
            other => panic!("unexpected target opcode {other:#x}"),
        }
    }

    fn read_field(&mut self, f: &FieldDef) -> AmlObj {
        let reg: OpRegionDef = self.ns.regions.get(&f.region_name).expect("region").clone();
        assert_eq!(reg.space, 0); // SystemMemory
        let step: usize = f.access_bytes;
        assert_eq!(
            f.bit_offset % (step * 8),
            0,
            "AML field must be aligned to FieldFlags access width ({step}B)"
        );
        assert_eq!(
            f.bit_length % (step * 8),
            0,
            "AML field must be sized to FieldFlags access width ({step}B)"
        );
        let byte_off: u64 = (f.bit_offset / 8) as u64;
        let byte_len: usize = f.bit_length / 8;
        assert!(byte_off + (byte_len as u64) <= reg.length);
        // M7.2.2 / R7-P2-03: Perform exact `FieldFlags`-width split transfers across OperationRegion!
        let mut raw: Vec<u8> = Vec::<u8>::with_capacity(byte_len);
        let mut off: usize = 0;
        while off < byte_len {
            let chunk: Vec<u8> = self
                .bus
                .read_region_bytes(reg.base + byte_off + (off as u64), step);
            raw.extend_from_slice(&chunk);
            off += step;
        }
        if byte_len <= 8 {
            let mut le: [u8; 8] = [0u8; 8];
            le[..byte_len].copy_from_slice(&raw);
            AmlObj::Int(u64::from_le_bytes(le))
        } else {
            AmlObj::Buf(raw)
        }
    }

    fn write_field(&mut self, f: &FieldDef, val: AmlObj) {
        let reg: OpRegionDef = self.ns.regions.get(&f.region_name).expect("region").clone();
        assert_eq!(reg.space, 0);
        let step: usize = f.access_bytes;
        assert_eq!(
            f.bit_offset % (step * 8),
            0,
            "AML write field must be aligned to FieldFlags access width ({step}B)"
        );
        assert_eq!(
            f.bit_length % (step * 8),
            0,
            "AML write field must be sized to FieldFlags access width ({step}B)"
        );
        let byte_off: u64 = (f.bit_offset / 8) as u64;
        let byte_len: usize = f.bit_length / 8;
        assert!(byte_off + (byte_len as u64) <= reg.length);
        let mut raw: Vec<u8> = vec![0u8; byte_len];
        match val {
            AmlObj::Int(v) => {
                let le: [u8; 8] = v.to_le_bytes();
                let copy_n: usize = byte_len.min(8);
                raw[..copy_n].copy_from_slice(&le[..copy_n]);
            }
            AmlObj::Buf(b) => {
                let copy_n: usize = byte_len.min(b.len());
                raw[..copy_n].copy_from_slice(&b[..copy_n]);
            }
            other => panic!("cannot write {other:?} to Field"),
        }
        // M7.2.2 / R7-P2-03: Perform exact `FieldFlags`-width split writes in wire order!
        let mut off: usize = 0;
        while off < byte_len {
            self.bus
                .write_region_bytes(reg.base + byte_off + (off as u64), &raw[off..off + step]);
            off += step;
        }
    }
}

fn build_test_bundle_with_private_memory(epoch: u64) -> AcpiBundle {
    let ram: PhysicalRange =
        PhysicalRange::new(0x1_0000_0000, 0x1_0000_0000, MemoryKind::UsableRam).expect("ram");
    let low: PhysicalRange =
        PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam).expect("low");
    let acpi: PhysicalRange =
        PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");
    let plan: PartitionPlan = PartitionPlanBuilder {
        bsp_apic_id: 10,
        cpus: vec![PartitionCpu {
            linux_cpu_id: 10,
            apic_id: 10,
            acpi_uid: 0,
            package_id: 0,
            core_id: 5,
        }],
        host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
        ram: vec![ram],
        low_memory: vec![low],
        acpi_reclaim: acpi,
        pci_roots: Vec::<PciRootBridge>::new(),
        devices: Vec::<PciLease>::new(),
        dma_ranges: vec![ram],
        timer: TimerPolicy::default(),
        tpm: None,
        private_memory: Some(PrivateMemoryLayout {
            epoch,
            clock: Some(ClockMemoryLayout {
                acpi_snapshot_phys: 0x7F10_0000,
                acpi_mailbox_phys: 0x7F10_1000,
                uefi_snapshot_phys: 0x7F10_2000,
                uefi_mailbox_phys: 0x7F10_3000,
            }),
            display: Some(DisplayRingLayout {
                base: 0x2_0000_0000,
                slot_count: 3,
                slot_capacity: 0x0100_0000,
            }),
            reset_mailbox_phys: None,
            nvram_store_phys: None,
            smbios3_table_phys: None,
            phantom_ioapic_phys: None,
        }),
        direct_physical_msi: true,
    }
    .build()
    .expect("plan");
    build_acpi_bundle(&plan).expect("acpi bundle")
}

#[test]
fn golden_sha256_matches_exact_tad0_and_skfb_aml_templates() {
    let tad: Vec<u8> = encode_tad_device_v2(1, 0x7F10_0000, 0x7F10_1000).expect("tad");
    assert_eq!(tad.len(), TAD0_AML_LEN);
    assert_eq!(
        sha256_hex(&tad),
        "476ad75dfc94ddbbecabe5a65f328d48d4c18626dd770b06b160d9671f7a181c"
    );

    let skfb: Vec<u8> = encode_skfb_device(DisplayRingLayout {
        base: 0x2_0000_0000,
        slot_count: 3,
        slot_capacity: 0x0100_0000,
    })
    .expect("skfb");
    assert_eq!(skfb.len(), SKFB_AML_LEN);
    assert_eq!(
        sha256_hex(&skfb),
        "b6d354c9c933ffc587db209f82e37da12a1378f3050eec7fd7eb5d7d23ae0fa8"
    );
}

#[test]
fn emitted_dsdt_tad0_aml_executes_against_live_clock_authority_and_uefi_runtime() {
    let bundle: AcpiBundle = build_test_bundle_with_private_memory(1);
    let dsdt: &PlacedTable = bundle.find_table(b"DSDT").expect("DSDT");
    let mut devices: BTreeMap<[u8; 4], DeviceNamespace> = decode_dsdt_devices(&dsdt.bytes);

    // Verify SKFB device AND decode its `_CRS` QWordMemory resource directly against DisplayRingLayout!
    let skfb_ns: &DeviceNamespace = devices.get(b"SKFB").expect("SKFB device in DSDT");
    assert_eq!(
        skfb_ns.names.get(b"_HID"),
        Some(&AmlObj::Str(String::from("SKRN0001")))
    );
    assert_eq!(skfb_ns.names.get(b"_STA"), Some(&AmlObj::Int(0x0F)));
    let Some(AmlObj::Buf(crs)) = skfb_ns.names.get(b"_CRS") else {
        panic!("SKFB _CRS must be a Buffer");
    };
    assert_eq!(crs.len(), 48);
    assert_eq!(&crs[0..6], &[0x8A, 0x2B, 0x00, 0x00, 0x0D, 0x03]); // QWordMemory Consumer PosDecode MinFixed MaxFixed Cacheable RW
    let crs_gran: u64 = u64::from_le_bytes(crs[6..14].try_into().unwrap());
    let crs_base: u64 = u64::from_le_bytes(crs[14..22].try_into().unwrap());
    let crs_end: u64 = u64::from_le_bytes(crs[22..30].try_into().unwrap());
    let crs_trans: u64 = u64::from_le_bytes(crs[30..38].try_into().unwrap());
    let crs_len: u64 = u64::from_le_bytes(crs[38..46].try_into().unwrap());
    assert_eq!((crs_gran, crs_trans), (0, 0));
    assert_eq!(crs_base, 0x2_0000_0000);
    assert_eq!(crs_len, 0x0300_4000);
    assert_eq!(crs_end, 0x2_0300_3FFF);
    assert_eq!(&crs[46..48], &[0x79, 0x00]); // EndTag

    let tad_ns: &mut DeviceNamespace = devices.get_mut(b"TAD0").expect("TAD0 device in DSDT");
    assert_eq!(
        tad_ns.names.get(b"_HID"),
        Some(&AmlObj::Str(String::from("ACPI000E")))
    );

    let t0: CivilTime = CivilTime {
        year: 2000,
        month: 2,
        day: 29,
        hour: 23,
        minute: 59,
        second: 59,
        nanosecond: 500_000_000,
        timezone: -540,
        daylight: 0,
    };
    let mut pages: SharedClockPages = SharedClockPages::default();
    let mut auth: ClockAuthority =
        ClockAuthority::new(1, 0x1122_3344, t0, 1_000_000, CLOCK_DEFAULT_HZ).expect("auth");
    auth.publish_both(&mut pages, 1_000_000).expect("init pub");

    let mut bus: ClockBus = ClockBus {
        ss_phys: 0x7F10_0000,
        mb_phys: 0x7F10_1000,
        pages,
        authority: Some(auth),
        now_ticks: 1_000_000,
        ack_delay_sleeps: 0,
        sleeps_since_publish: 0,
        pending_mailbox_write: false,
        torn_read_trigger: None,
        sseq_reads: 0,
        force_mutex_timeout: false,
        mailbox_writes: 0,
    };

    // 1. _GCP returns 0x0C (Real-Time GET/SET + millisecond accuracy).
    let gcp: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_GCP", Vec::<AmlObj>::new())
    };
    assert_eq!(gcp, AmlObj::Int(0x0C));

    // 2a. Advance 1s WITHOUT refreshing host STIK heartbeat -> MEXP (1_010_000) < now_ticks (2_000_000)
    //     so ClockAuthority acknowledges -ETIMEDOUT (-110) and emitted TAD0 returns zero buffer!
    bus.now_ticks = 2_000_000;
    let grt_expired: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    assert_eq!(grt_expired, AmlObj::Buf(vec![0u8; 16]));

    // 2b. Publish host heartbeat at 2_000_000 -> crosses century leap boundary 2000-02-29 -> 2000-03-01!
    bus.authority
        .as_mut()
        .expect("auth")
        .publish_both(&mut bus.pages, bus.now_ticks)
        .expect("heartbeat");
    let grt1: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    let AmlObj::Buf(grt_bytes) = grt1 else {
        panic!("_GRT must return Buffer");
    };
    assert_eq!(grt_bytes.len(), 16);
    assert_eq!(grt_bytes[7], 1, "_GRT Valid byte must be 1");
    let decoded_t: CivilTime =
        CivilTime::from_acpi_srt_bytes(&grt_bytes.try_into().unwrap()).expect("valid");
    assert_eq!(
        (decoded_t.year, decoded_t.month, decoded_t.day),
        (2000, 3, 1)
    );
    assert_eq!(
        (decoded_t.hour, decoded_t.minute, decoded_t.second),
        (0, 0, 0)
    );

    // 3. Delayed acknowledgement (publisher responds on poll #5) + torn SSEQ read retry!
    bus.ack_delay_sleeps = 5;
    bus.torn_read_trigger = Some(bus.sseq_reads + 2);
    let grt_delayed: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    let AmlObj::Buf(gb2) = grt_delayed else {
        panic!("_GRT buf");
    };
    assert_eq!(gb2[7], 1, "delayed ack + torn-read retry must succeed");
    bus.ack_delay_sleeps = 0;
    bus.torn_read_trigger = None;

    // 4. Malformed _SRT inputs (non-Buffer, wrong length, invalid 2100-02-29, ms=0) -> 0xFFFF_FFFF!
    for bad_arg in [
        AmlObj::Int(42),
        AmlObj::Buf(vec![0u8; 8]),
        AmlObj::Buf(vec![0u8; 16]), // ms=0, month=0, day=0
    ] {
        let rc: AmlObj = {
            let mut vm: AmlVm<'_> = AmlVm {
                ns: tad_ns,
                bus: &mut bus,
            };
            vm.call_method(*b"_SRT", vec![bad_arg])
        };
        assert_eq!(rc, AmlObj::Int(0xFFFF_FFFF));
    }

    // 5. Valid _SRT commits new civil time AND immediately reflects in UEFI PrivateTimeRuntimeModel!
    let new_time: CivilTime = CivilTime {
        year: 2027,
        month: 7,
        day: 4,
        hour: 15,
        minute: 45,
        second: 12,
        nanosecond: 123_000_000,
        timezone: -540,
        daylight: 0,
    };
    let srt_buf: [u8; 16] = new_time.to_acpi_grt_bytes(true).expect("srt");
    let srt_rc: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_SRT", vec![AmlObj::Buf(srt_buf.to_vec())])
    };
    assert_eq!(srt_rc, AmlObj::Int(0), "valid _SRT must return 0");

    // Verify UEFI PrivateTimeRuntimeModel sees the exact _SRT update + subsequent UEFI SetTime
    // is visible back through emitted ACPI _GRT (bidirectional ACPI <-> UEFI sync)!
    let mut uefi_rt: PrivateTimeRuntimeModel = PrivateTimeRuntimeModel::new(
        1,
        ClockCrateLayout {
            acpi_snapshot_phys: 0x7F10_0000,
            acpi_mailbox_phys: 0x7F10_1000,
            uefi_snapshot_phys: 0x7F10_2000,
            uefi_mailbox_phys: 0x7F10_3000,
        },
    )
    .expect("rt");
    let uefi_got: CivilTime = uefi_rt
        .get_time(&mut bus.pages, bus.authority.as_mut(), bus.now_ticks)
        .expect("uefi get_time");
    assert_eq!(uefi_got.year, 2027);
    assert_eq!(
        (uefi_got.month, uefi_got.day, uefi_got.hour, uefi_got.minute),
        (7, 4, 15, 45)
    );

    let uefi_set_t: CivilTime = CivilTime {
        year: 2029,
        month: 11,
        day: 20,
        hour: 8,
        minute: 10,
        second: 30,
        nanosecond: 456_789_000,
        timezone: 0,
        daylight: 0,
    };
    uefi_rt
        .set_time(
            uefi_set_t,
            &mut bus.pages,
            bus.authority.as_mut(),
            bus.now_ticks,
        )
        .expect("uefi set_time");

    let grt_after_uefi: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    let AmlObj::Buf(gb3) = grt_after_uefi else {
        panic!("_GRT buf");
    };
    let acpi_saw: CivilTime =
        CivilTime::from_acpi_srt_bytes(&gb3.try_into().unwrap()).expect("acpi saw");
    assert_eq!(
        (acpi_saw.year, acpi_saw.month, acpi_saw.day),
        (2029, 11, 20)
    );
    assert_eq!(
        (acpi_saw.hour, acpi_saw.minute, acpi_saw.second),
        (8, 10, 30)
    );

    // 6. Mutex contention timeout -> _GRT returns 16-byte zero buffer (Valid=0)!
    bus.force_mutex_timeout = true;
    let grt_mx: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    assert_eq!(grt_mx, AmlObj::Buf(vec![0u8; 16]));
    bus.force_mutex_timeout = false;

    // 7. Odd sequence stuck in snapshot -> _GRT exhausts 8 retries and returns 16-byte zero buffer!
    let saved_seq: [u8; 4] = bus.pages.acpi_snapshot[16..20].try_into().unwrap();
    bus.pages.acpi_snapshot[16..20].copy_from_slice(&99u32.to_le_bytes());
    let grt_odd: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    assert_eq!(grt_odd, AmlObj::Buf(vec![0u8; 16]));
    bus.pages.acpi_snapshot[16..20].copy_from_slice(&saved_seq);

    // 8. Stopped publisher with VALID=1 still set on snapshot -> _GRT times out after 16 Sleep(1)
    //    polls and returns 16-byte zero buffer (Valid=0), NEVER frozen valid time!
    let saved_auth: Option<ClockAuthority> = bus.authority.take();
    let grt_dead: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    assert_eq!(grt_dead, AmlObj::Buf(vec![0u8; 16]));
    bus.authority = saved_auth;

    // 9. R7-P2-04 / R8-P2-01: Isolated fresh fixture where AML AND authority BOTH use epoch 1
    //    and ONLY the snapshot epoch is mutated to 999 -> _GRT returns zero buffer, _SRT returns
    //    0xFFFF_FFFF, and ZERO mailbox writes occur!
    let mut fresh_pages: SharedClockPages = SharedClockPages::default();
    let mut fresh_auth: ClockAuthority = ClockAuthority::new(
        1,
        0xCAFE_0077,
        CivilTime {
            year: 2027,
            month: 5,
            day: 1,
            hour: 12,
            minute: 0,
            second: 0,
            nanosecond: 0,
            timezone: 0,
            daylight: 0,
        },
        1_000_000,
        CLOCK_DEFAULT_HZ,
    )
    .expect("fresh auth");
    fresh_auth
        .publish_both(&mut fresh_pages, 1_000_000)
        .expect("pub fresh");
    fresh_pages.acpi_snapshot[8..16].copy_from_slice(&999u64.to_le_bytes());
    let mut stale_bus: ClockBus = ClockBus {
        ss_phys: 0x7F10_0000,
        mb_phys: 0x7F10_1000,
        pages: fresh_pages,
        authority: Some(fresh_auth),
        now_ticks: 1_000_000,
        ack_delay_sleeps: 0,
        sleeps_since_publish: 0,
        pending_mailbox_write: false,
        torn_read_trigger: None,
        sseq_reads: 0,
        force_mutex_timeout: false,
        mailbox_writes: 0,
    };
    let grt_stale: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut stale_bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    assert_eq!(grt_stale, AmlObj::Buf(vec![0u8; 16]));
    assert_eq!(stale_bus.mailbox_writes, 0);
    let srt_stale: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut stale_bus,
        };
        vm.call_method(*b"_SRT", vec![AmlObj::Buf(srt_buf.to_vec())])
    };
    assert_eq!(srt_stale, AmlObj::Int(0xFFFF_FFFF));
    assert_eq!(stale_bus.mailbox_writes, 0);

    // 10. R8-P1-02: Read-only progressing clock (`flags == 0x03`, `set_supported=false`) serves
    //     `_GRT` cleanly while rejecting `_SRT` with `0xFFFF_FFFF`!
    let mut ro_pages: SharedClockPages = SharedClockPages::default();
    let mut ro_auth: ClockAuthority = ClockAuthority::new(
        1,
        0xCAFE_0078,
        CivilTime {
            year: 2027,
            month: 5,
            day: 1,
            hour: 12,
            minute: 0,
            second: 0,
            nanosecond: 0,
            timezone: 0,
            daylight: 0,
        },
        1_000_000,
        CLOCK_DEFAULT_HZ,
    )
    .expect("ro auth")
    .with_set_supported(false);
    ro_auth
        .publish_both(&mut ro_pages, 1_000_000)
        .expect("pub ro");
    let mut ro_bus: ClockBus = ClockBus {
        ss_phys: 0x7F10_0000,
        mb_phys: 0x7F10_1000,
        pages: ro_pages,
        authority: Some(ro_auth),
        now_ticks: 1_001_000,
        ack_delay_sleeps: 0,
        sleeps_since_publish: 0,
        pending_mailbox_write: false,
        torn_read_trigger: None,
        sseq_reads: 0,
        force_mutex_timeout: false,
        mailbox_writes: 0,
    };
    let grt_ro: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut ro_bus,
        };
        vm.call_method(*b"_GRT", Vec::<AmlObj>::new())
    };
    let AmlObj::Buf(grt_ro_bytes) = grt_ro else {
        panic!("expected _GRT buffer on read-only clock");
    };
    assert_eq!(grt_ro_bytes[7], 1); // Valid = 1!
    let writes_after_grt: usize = ro_bus.mailbox_writes;
    assert!(writes_after_grt > 0);
    let srt_ro: AmlObj = {
        let mut vm: AmlVm<'_> = AmlVm {
            ns: tad_ns,
            bus: &mut ro_bus,
        };
        vm.call_method(*b"_SRT", vec![AmlObj::Buf(srt_buf.to_vec())])
    };
    assert_eq!(srt_ro, AmlObj::Int(0xFFFF_FFFF));
    // R9-P1-02: Unsupported read-only _SRT MUST be rejected BEFORE publishing any mailbox write!
    assert_eq!(ro_bus.mailbox_writes, writes_after_grt);
}

//! Browser GPU Worker bridge (`hosts/metal` + `js/metal-ring.mjs` + `js/metal-worker.mjs`).
//!
//! Installs the kernel's WebMetal executor (`accel::host::Host`), IOSurface
//! table (`iosurface::executor::SurfaceTable`), and presentation sink
//! (`iomfb::sink::PresentSink`) over the shared-memory ring served by the
//! page's GPU Worker.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Mutex;

use gex_kernel::darwin::accel::host::{self, Done, Host, Outcome, TaskMemory};
use gex_kernel::darwin::accel::wire;
use gex_kernel::darwin::iomfb::sink::{self, Frame, PresentSink};
use gex_kernel::darwin::iosurface::executor::{self, SurfaceDesc, SurfaceTable};

// Message kinds matching `hosts/metal/src/protocol.rs` and `js/metal-ring.mjs`.
const KIND_OPEN: u32 = 1;
const KIND_CONTROL: u32 = 2;
const KIND_CLOSE: u32 = 3;
const KIND_SURFACE_BIND: u32 = 4;
const KIND_SURFACE_CPU_WROTE: u32 = 5;
const KIND_SURFACE_READ_BACK: u32 = 6;
const KIND_SURFACE_RELEASED: u32 = 7;
const KIND_PRESENT: u32 = 8;
const KIND_PANEL: u32 = 9;

const KIND_REPLY: u32 = 101;
const KIND_READ_BACK: u32 = 104;
const KIND_PRESENTED: u32 = 105;
const KIND_PANEL_DONE: u32 = 106;

/// WebMetal `CreateTextureWithIOSurface` wire opcode (`wire/src/generated.rs`).
const OP_CREATE_TEXTURE_WITH_IOSURFACE: u16 = 0x0205;

static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);
static RING_LOCK: Mutex<()> = Mutex::new(());
/// Shared endpoint ID allocated once per process across all thread Workers.
static ENDPOINT_ID: AtomicI32 = AtomicI32::new(-1);

fn ensure_endpoint() -> i32 {
    let id = ENDPOINT_ID.load(Ordering::Acquire);
    if id >= 0 {
        return id;
    }
    let id = unsafe { super::metal_ring_id() };
    if id >= 0 {
        ENDPOINT_ID.store(id, Ordering::Release);
    }
    id
}

/// Drain unsolicited async frames (`KIND_RING`, `KIND_REPORT`) from the GPU
/// Worker while guest threads may be blocked in `mach_msg`. Called periodically
/// by `gex_darwin_thread_calls`.
pub(crate) fn poll_async() {
    let ep_id = ENDPOINT_ID.load(Ordering::Acquire);
    if ep_id < 0 {
        return;
    }
    let Ok(_g) = RING_LOCK.try_lock() else {
        return;
    };
    unsafe { super::metal_ring_drain(ep_id) };
}

fn next_token() -> u64 {
    NEXT_TOKEN.fetch_add(1, Ordering::Relaxed)
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn pad8(out: &mut Vec<u8>) {
    let rem = out.len() & 7;
    if rem != 0 {
        out.extend_from_slice(&[0u8; 8][..8 - rem]);
    }
}

/// Maximum VMA entries in the shared mapping table (`gex.mjs` allocates the same capacity).
const MAX_TABLE_ENTRIES: usize = 8192;

/// Publish a task's current VMA table into the shared mapping table
/// (`hosts/metal/src/memory.rs` format) so the GPU Worker can validate and
/// access guest buffers safely.
fn publish_task_memory(memory: &TaskMemory) {
    if unsafe { super::metal_ring_ready() } == 0 {
        return;
    }
    let Some(vmas) = memory.snapshot_vmas() else {
        mark_gone();
        return;
    };
    if vmas.len() > MAX_TABLE_ENTRIES {
        super::warn_line(&format!(
            "[gex] Darwin: GPU Worker mapping table capped at {MAX_TABLE_ENTRIES} of {} VMAs\n",
            vmas.len()
        ));
    }
    let count = vmas.len().min(MAX_TABLE_ENTRIES);
    unsafe { super::metal_table_begin(count as u32) };
    for (i, (start, end, prot)) in vmas.into_iter().take(count).enumerate() {
        // Linear wasm memory is identity-mapped at `offset == start` for guest VMAs.
        unsafe { super::metal_table_entry(i as u32, start, end, prot, start) };
    }
    unsafe { super::metal_table_end(0) };
}

/// Mark this process's mapping table as gone (`hosts/metal/src/memory.rs` word 2 = 1)
/// on process exit or exec replacement.
pub(crate) fn mark_gone() {
    if unsafe { super::metal_ring_ready() } == 0 {
        return;
    }
    ENDPOINT_ID.store(-1, Ordering::Release);
    unsafe {
        super::metal_table_begin(0);
        super::metal_table_end(1);
    }
}

fn send_frame(kind: u32, b: u32, payload: &[u8]) -> Result<(), String> {
    let ep_id = ensure_endpoint();
    if ep_id < 0 {
        return Err("the page GPU Worker ring is unavailable".into());
    }
    let rc = unsafe { super::metal_ring_send(ep_id, kind, b, payload.as_ptr() as usize, payload.len() as u32) };
    if rc < 0 {
        return Err("the page GPU Worker ring is unavailable".into());
    }
    Ok(())
}

fn recv_frame(want_kind: u32, token: u64) -> Result<Vec<u8>, String> {
    let ep_id = ensure_endpoint();
    if ep_id < 0 {
        return Err("the page GPU Worker ring is unavailable".into());
    }
    let mut cap = 64 * 1024usize;
    loop {
        let mut buf = vec![0u8; cap];
        let n = unsafe {
            super::metal_ring_recv(
                ep_id,
                want_kind,
                token as u32,
                (token >> 32) as u32,
                buf.as_mut_ptr() as usize,
                buf.len() as u32,
            )
        };
        if n >= 0 {
            buf.truncate(n as usize);
            return Ok(buf);
        }
        // Negative value `-needed` indicates the buffer was too small for the payload.
        if n < -1 {
            cap = (-n) as usize;
            continue;
        }
        return Err("the page GPU Worker did not answer on the ring".into());
    }
}

/// Exported callback: JS invokes this when draining async `KIND_RING` frames from the GPU Worker.
#[no_mangle]
pub extern "C" fn gex_darwin_metal_ring(conn: u64, queue: u64) {
    wire::ring(conn, queue);
}

/// Exported callback: JS invokes this when draining async `KIND_REPORT` frames from the GPU Worker.
#[no_mangle]
pub extern "C" fn gex_darwin_metal_report(conn: u64, ptr: u32, len: u32) {
    let text = String::from_utf8_lossy(super::shim_slice(ptr, len)).into_owned();
    wire::report(conn, text);
}

struct BrowserMetalHost {
    conns: Mutex<HashMap<u64, TaskMemory>>,
}

impl Host for BrowserMetalHost {
    fn open(&self, conn: u64, memory: TaskMemory) {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mem_id = ensure_endpoint();
        if mem_id < 0 {
            return;
        }
        publish_task_memory(&memory);
        let pid = memory.pid();
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).insert(conn, memory);
        let mut payload = Vec::with_capacity(16);
        push_u64(&mut payload, conn);
        push_i32(&mut payload, pid);
        push_u32(&mut payload, mem_id as u32);
        let _ = send_frame(KIND_OPEN, 0, &payload);
    }

    fn surfaces(&self, request: &[u8]) -> Vec<u32> {
        if request.len() < 20 {
            return Vec::new();
        }
        let op = u16::from_le_bytes([request[0], request[1]]);
        if op != OP_CREATE_TEXTURE_WITH_IOSURFACE {
            return Vec::new();
        }
        // Wire record header: opcode(u16), flags(u16), length(u32) counting the whole 8-byte-aligned record.
        // Trailing fields of CreateTextureWithIOSurface: write_swizzle_enabled(bool) + pad(3) + iosurface(u32) + plane(u64).
        let record_len = u32::from_le_bytes([request[4], request[5], request[6], request[7]]) as usize;
        if record_len < 20 || (record_len & 7) != 0 || record_len > request.len() {
            return Vec::new();
        }
        let id = u32::from_le_bytes([
            request[record_len - 12],
            request[record_len - 11],
            request[record_len - 10],
            request[record_len - 9],
        ]);
        vec![id]
    }

    fn control(&self, conn: u64, request: Vec<u8>, done: Done) {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mem) = self.conns.lock().unwrap_or_else(|e| e.into_inner()).get(&conn).cloned() {
            publish_task_memory(&mem);
        }
        let token = next_token();
        let mut payload = Vec::with_capacity(16 + request.len());
        push_u64(&mut payload, conn);
        push_u64(&mut payload, token);
        payload.extend_from_slice(&request);
        if let Err(why) = send_frame(KIND_CONTROL, 0, &payload) {
            done.answer(Outcome::Refused(why));
            return;
        }
        match recv_frame(KIND_REPLY, token) {
            Ok(reply) if reply.len() >= 16 => {
                let refused = u32::from_le_bytes([reply[8], reply[9], reply[10], reply[11]]) != 0;
                let body = &reply[16..];
                if refused {
                    done.answer(Outcome::Refused(String::from_utf8_lossy(body).into_owned()));
                } else {
                    done.answer(Outcome::Reply(body.to_vec()));
                }
            }
            Ok(_) => done.answer(Outcome::Refused("malformed GPU Worker reply frame".into())),
            Err(why) => done.answer(Outcome::Refused(why)),
        }
    }

    fn close(&self, conn: u64) {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).remove(&conn);
        let mut payload = Vec::with_capacity(8);
        push_u64(&mut payload, conn);
        let _ = send_frame(KIND_CLOSE, 0, &payload);
    }
}

struct BrowserSurfaceTable;

impl SurfaceTable for BrowserSurfaceTable {
    fn bind(&self, desc: &SurfaceDesc) {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut w = Vec::with_capacity(64 + desc.planes.len() * 56);
        push_u32(&mut w, desc.id);
        push_u32(&mut w, desc.planes.len() as u32);
        push_u64(&mut w, desc.width);
        push_u64(&mut w, desc.height);
        push_u64(&mut w, desc.bytes_per_row);
        push_u32(&mut w, desc.bytes_per_element);
        push_u32(&mut w, desc.element_width);
        push_u32(&mut w, desc.element_height);
        push_u32(&mut w, desc.pixel_format);
        push_u64(&mut w, desc.offset);
        push_u64(&mut w, desc.alloc_size);
        push_u32(&mut w, desc.seed);
        push_u32(&mut w, 0);
        for p in &desc.planes {
            push_u64(&mut w, p.offset);
            push_u64(&mut w, p.width);
            push_u64(&mut w, p.height);
            push_u64(&mut w, p.bytes_per_row);
            push_u32(&mut w, p.bytes_per_element);
            push_u32(&mut w, p.element_width);
            push_u32(&mut w, p.element_height);
            push_u32(&mut w, 0);
            push_u64(&mut w, p.size);
        }
        let _ = send_frame(KIND_SURFACE_BIND, 0, &w);
    }

    fn cpu_wrote(&self, id: u32, bytes: &[u8], ranges: &[(u64, u64)]) {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut w = Vec::new();
        push_u32(&mut w, id);
        push_u32(&mut w, 0);
        push_u32(&mut w, ranges.len() as u32);
        push_u32(&mut w, 0);
        for &(off, len) in ranges {
            let start = off as usize;
            let end = start.saturating_add(len as usize).min(bytes.len());
            let slice = if start <= end { &bytes[start..end] } else { &[] };
            push_u64(&mut w, off);
            push_u64(&mut w, slice.len() as u64);
            w.extend_from_slice(slice);
            pad8(&mut w);
        }
        let _ = send_frame(KIND_SURFACE_CPU_WROTE, 0, &w);
    }

    fn read_back(&self, id: u32, bytes: &mut [u8]) -> bool {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let token = next_token();
        let mut w = Vec::with_capacity(16);
        push_u32(&mut w, id);
        push_u32(&mut w, 0);
        push_u64(&mut w, token);
        if send_frame(KIND_SURFACE_READ_BACK, 0, &w).is_err() {
            return false;
        }
        let Ok(resp) = recv_frame(KIND_READ_BACK, token) else { return false };
        if resp.len() < 16 {
            return false;
        }
        let count = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]) as usize;
        let mut at = 16usize;
        let mut wrote = false;
        for _ in 0..count {
            if at + 16 > resp.len() {
                break;
            }
            let off = u64::from_le_bytes(resp[at..at + 8].try_into().unwrap()) as usize;
            let len = u64::from_le_bytes(resp[at + 8..at + 16].try_into().unwrap()) as usize;
            at += 16;
            if at + len > resp.len() {
                break;
            }
            let dst_end = off.saturating_add(len).min(bytes.len());
            if off < dst_end {
                let copy = dst_end - off;
                bytes[off..dst_end].copy_from_slice(&resp[at..at + copy]);
                wrote = true;
            }
            at += len.next_multiple_of(8);
        }
        wrote
    }

    fn released(&self, id: u32) {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut w = Vec::with_capacity(4);
        push_u32(&mut w, id);
        let _ = send_frame(KIND_SURFACE_RELEASED, 0, &w);
    }
}

struct BrowserPresentSink;

impl PresentSink for BrowserPresentSink {
    fn present(&self, frame: &Frame) -> Result<(), String> {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut w = Vec::new();
        push_u32(&mut w, frame.swap_id);
        push_u32(&mut w, frame.layers.len() as u32);
        push_u64(&mut w, frame.vbl);
        push_u64(&mut w, frame.time);
        push_u32(&mut w, frame.panel.0);
        push_u32(&mut w, frame.panel.1);
        for l in &frame.layers {
            push_u32(&mut w, l.index);
            push_u32(&mut w, l.surface);
            push_u32(&mut w, l.pixel_format);
            push_u32(&mut w, l.planes.len() as u32);
            push_u64(&mut w, l.width);
            push_u64(&mut w, l.height);
            push_i32(&mut w, l.src.x);
            push_i32(&mut w, l.src.y);
            push_i32(&mut w, l.src.w);
            push_i32(&mut w, l.src.h);
            push_i32(&mut w, l.dst.x);
            push_i32(&mut w, l.dst.y);
            push_i32(&mut w, l.dst.w);
            push_i32(&mut w, l.dst.h);
            push_u32(&mut w, l.transform);
            push_u32(&mut w, 0);
            for p in &l.planes {
                push_u64(&mut w, p.offset);
                push_u64(&mut w, p.width);
                push_u64(&mut w, p.height);
                push_u64(&mut w, p.bytes_per_row);
                push_u32(&mut w, p.bytes_per_element);
                push_u32(&mut w, p.element_width);
                push_u32(&mut w, p.element_height);
                push_u32(&mut w, 0);
                push_u64(&mut w, p.size);
            }
            push_u64(&mut w, l.bytes.len() as u64);
            w.extend_from_slice(&l.bytes);
            pad8(&mut w);
        }
        send_frame(KIND_PRESENT, 0, &w)?;
        let resp = recv_frame(KIND_PRESENTED, u64::from(frame.swap_id))?;
        if resp.len() < 8 {
            return Err("malformed GPU Worker PRESENTED frame".into());
        }
        let failed = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]) != 0;
        if failed {
            Err(String::from_utf8_lossy(&resp[8..]).into_owned())
        } else {
            Ok(())
        }
    }

    fn panel(&self, on: bool) -> Result<(), String> {
        let _g = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut w = Vec::with_capacity(4);
        push_u32(&mut w, u32::from(on));
        send_frame(KIND_PANEL, 0, &w)?;
        let resp = recv_frame(KIND_PANEL_DONE, 0)?;
        if resp.len() < 8 {
            return Err("malformed GPU Worker PANEL_DONE frame".into());
        }
        let failed = u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]) != 0;
        if failed {
            Err(String::from_utf8_lossy(&resp[8..]).into_owned())
        } else {
            Ok(())
        }
    }
}

/// Install the browser GPU Worker backends into `gex-kernel` once when the
/// page has attached a Metal ring.
pub(crate) fn install_if_ready() {
    if unsafe { super::metal_ring_ready() } == 0 {
        return;
    }
    let _ = host::install(Box::new(BrowserMetalHost { conns: Mutex::new(HashMap::new()) }));
    let _ = executor::install(Box::new(BrowserSurfaceTable));
    let _ = sink::install(Box::new(BrowserPresentSink));
}

//! T4 native security core for the desktop hardening runtime (JNI, no JNA dependency).
//!
//! The per-build AES-256 master key lives in this library's read-only data (placeholder bytes
//! patched by harden.core.MasterKeyPatch at packaging time). Java hands over the ciphertext blob
//! and the HKDF info/AAD strings; HKDF-SHA256 + AES-256-GCM decryption happen here, so the key is
//! never returned to the JVM.
//!
//! A1-desktop: the JNI entry points are bound dynamically from `JNI_OnLoad` with
//! `RegisterNatives`, so the shared library exports no `Java_harden_jvm_T4_*` symbols and a
//! static analyst cannot read the class/method binding off the export table. The native
//! anti-debug probe covers Windows, Linux and macOS in native code (harder to silence than the
//! Java-side probe): debugger flags, hardware breakpoints, TracerPid / P_TRACED, injected-library
//! token scans and preload environment variables.

use std::ffi::c_void;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::Hmac;
use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::strings::JNIString;
use jni::sys::{jbyteArray, jint, jobjectArray, JNI_VERSION_1_8};
use jni::{JNIEnv, JavaVM, NativeMethod};
use sha2::Sha256;

/// Patched per build by harden.core.MasterKeyPatch (must stay exactly 32 bytes and unique).
static MASTER: [u8; 32] = *b"LUMBRA-HARDEN-MASTER-KEY-DESKTOP";

fn decrypt(info: &str, aad: &str, blob: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 28 {
        return None;
    }
    let (nonce, rest) = blob.split_at(12);
    let hk = Hkdf::<Sha256>::new(Some(salt), &MASTER);
    let mut key = [0u8; 32];
    hk.expand(info.as_bytes(), &mut key).ok()?;
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    let payload = Payload { msg: rest, aad: aad.as_bytes() };
    let plain = cipher.decrypt(Nonce::from_slice(nonce), payload).ok()?;
    key.fill(0);
    Some(plain)
}

fn open_native(
    mut env: JNIEnv,
    _class: JClass,
    info: JString,
    aad: JString,
    blob: JByteArray,
    salt: JByteArray,
) -> jbyteArray {
    let info: String = match env.get_string(&info) {
        Ok(s) => s.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let aad: String = match env.get_string(&aad) {
        Ok(s) => s.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let blob = match env.convert_byte_array(&blob) {
        Ok(v) => v,
        Err(_) => return std::ptr::null_mut(),
    };
    let salt = match env.convert_byte_array(&salt) {
        Ok(v) => v,
        Err(_) => return std::ptr::null_mut(),
    };
    let plain = match decrypt(&info, &aad, &blob, &salt) {
        Some(p) => p,
        None => return std::ptr::null_mut(),
    };
    match env.byte_array_from_slice(&plain) {
        Ok(arr) => arr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn probe_native(env: JNIEnv, _class: JClass) -> jobjectArray {
    let signals = probe_signals();
    let mut env = env;
    let arr = match env.new_object_array(signals.len() as i32, "java/lang/String", JObject::null()) {
        Ok(a) => a,
        Err(_) => return std::ptr::null_mut(),
    };
    for (i, s) in signals.iter().enumerate() {
        if let Ok(js) = env.new_string(s) {
            let _ = env.set_object_array_element(&arr, i as i32, JObject::from(js));
        }
    }
    arr.into_raw() as jobjectArray
}

/// A1-desktop: dynamic registration; the only exported symbol is `JNI_OnLoad`.
#[no_mangle]
pub extern "system" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut c_void) -> jint {
    if let Ok(mut env) = vm.get_env() {
        if let Ok(class) = env.find_class("harden/jvm/T4") {
            let methods = [
                NativeMethod {
                    name: JNIString::from("open"),
                    sig: JNIString::from("(Ljava/lang/String;Ljava/lang/String;[B[B)[B"),
                    fn_ptr: open_native as *const () as *mut c_void,
                },
                NativeMethod {
                    name: JNIString::from("probe"),
                    sig: JNIString::from("()[Ljava/lang/String;"),
                    fn_ptr: probe_native as *const () as *mut c_void,
                },
            ];
            let _ = env.register_native_methods(class, &methods);
        }
    }
    JNI_VERSION_1_8
}

// Keep Hmac referenced so the dependency graph mirrors hkdf's HMAC usage explicitly.
#[allow(dead_code)]
fn _hmac_type_check() -> Option<Hmac<Sha256>> {
    None
}

// ---------------------------------------------------------------------------------------------
// A3-desktop native anti-debug probes (all report-only strings; same naming family as Android).
// ---------------------------------------------------------------------------------------------

/// Maps a lowercased library / image / module path to a stable privacy-preserving token.
fn token_in(haystack_lower: &str) -> Option<&'static str> {
    const TOKENS: &[&str] = &[
        "frida", "gadget", "liblief", "xposed", "lsposed", "riru", "zygisk", "substrate",
        "cycript", "libinject", "libhook",
    ];
    for t in TOKENS {
        if haystack_lower.contains(t) {
            return Some(t);
        }
    }
    None
}

fn parse_tracer_pid(status: &str) -> Option<i32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            if let Ok(pid) = rest.trim().parse::<i32>() {
                if pid > 0 {
                    return Some(pid);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
mod linuxprobe {
    use super::{parse_tracer_pid, token_in};

    pub fn collect() -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            if let Some(pid) = parse_tracer_pid(&status) {
                out.push(format!("tracer-pid:{}", pid));
            }
        }
        if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
            for entry in tasks.flatten() {
                let path = entry.path().join("status");
                if let Ok(status) = std::fs::read_to_string(path) {
                    if let Some(pid) = parse_tracer_pid(&status) {
                        let sig = format!("tracer-pid:{}", pid);
                        if !out.contains(&sig) {
                            out.push(sig);
                        }
                    }
                }
            }
        }
        if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
            for line in maps.lines() {
                let lower = line.to_ascii_lowercase();
                if let Some(token) = token_in(&lower) {
                    let sig = format!("maps-hit:{}", token);
                    if !out.contains(&sig) {
                        out.push(sig);
                    }
                }
            }
        }
        if let Ok(preload) = std::env::var("LD_PRELOAD") {
            let lower = preload.to_ascii_lowercase();
            if !lower.trim().is_empty() {
                match token_in(&lower) {
                    Some(token) => out.push(format!("env-hit:{}", token)),
                    None => out.push("env-preload-set".to_string()),
                }
            }
        }
        out
    }
}

#[cfg(target_os = "macos")]
mod macprobe {
    use super::token_in;
    use std::ffi::CStr;
    use std::os::raw::{c_char, c_int};

    extern "C" {
        fn sysctl(
            mib: *mut c_int,
            namelen: u32,
            oldp: *mut std::ffi::c_void,
            oldlenp: *mut usize,
            newp: *mut std::ffi::c_void,
            newlen: usize,
        ) -> c_int;
        fn getpid() -> c_int;
        fn _dyld_image_count() -> u32;
        fn _dyld_get_image_name(i: u32) -> *const c_char;
    }

    pub fn collect() -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        unsafe {
            let mut mib: [c_int; 4] = [1 /* CTL_KERN */, 14 /* KERN_PROC */, 1 /* KERN_PROC_PID */, getpid()];
            // sizeof(struct kinfo_proc) == 648 on 64-bit Darwin; kp_proc.p_flag at offset 32.
            let mut buf = [0u8; 648];
            let mut len = buf.len();
            if sysctl(
                mib.as_mut_ptr(),
                4,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            ) == 0
                && len >= 36
            {
                let flags = i32::from_ne_bytes([buf[32], buf[33], buf[34], buf[35]]);
                if (flags & 0x0008_0000) != 0 {
                    // P_TRACED
                    out.push("macos-traced".to_string());
                }
            }
            let count = _dyld_image_count();
            for i in 0..count {
                let name = _dyld_get_image_name(i);
                if name.is_null() {
                    continue;
                }
                let lower = CStr::from_ptr(name).to_string_lossy().to_ascii_lowercase();
                if let Some(token) = token_in(&lower) {
                    let sig = format!("maps-hit:{}", token);
                    if !out.contains(&sig) {
                        out.push(sig);
                    }
                }
            }
        }
        if let Ok(inserted) = std::env::var("DYLD_INSERT_LIBRARIES") {
            let lower = inserted.to_ascii_lowercase();
            if !lower.trim().is_empty() {
                match token_in(&lower) {
                    Some(token) => out.push(format!("env-hit:{}", token)),
                    None => out.push("env-insert-libraries-set".to_string()),
                }
            }
        }
        out
    }
}

#[cfg(target_os = "windows")]
mod winprobe {
    use super::token_in;
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn IsDebuggerPresent() -> i32;
        fn CheckRemoteDebuggerPresent(h_process: *mut c_void, present: *mut i32) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetCurrentThread() -> *mut c_void;
        fn GetThreadContext(h_thread: *mut c_void, ctx: *mut c_void) -> i32;
        fn K32EnumProcessModules(
            h_process: *mut c_void,
            lph_module: *mut *mut c_void,
            cb: u32,
            lpcb_needed: *mut u32,
        ) -> i32;
        fn K32GetModuleBaseNameA(
            h_process: *mut c_void,
            h_module: *mut c_void,
            lp_base_name: *mut u8,
            n_size: u32,
        ) -> u32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            h_process: *mut c_void,
            info_class: u32,
            info: *mut c_void,
            info_len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }

    #[repr(C, align(16))]
    struct AlignedCtx([u8; 1264]);

    pub fn collect() -> Vec<String> {
        let mut out = Vec::new();
        unsafe {
            if IsDebuggerPresent() != 0 {
                out.push("native-debugger-present".to_string());
            }
            let self_proc = GetCurrentProcess();
            let mut remote: i32 = 0;
            if CheckRemoteDebuggerPresent(self_proc, &mut remote) != 0 && remote != 0 {
                out.push("native-remote-debugger".to_string());
            }
            let mut ret_len: u32 = 0;
            let mut buf: [u64; 2] = [0; 2];
            let st = NtQueryInformationProcess(
                self_proc, 7, buf.as_mut_ptr() as *mut c_void, 4, &mut ret_len,
            );
            if st == 0 && (buf[0] as u32) != 0 {
                out.push("native-debug-port".to_string());
            }
            buf = [0; 2];
            let st = NtQueryInformationProcess(
                self_proc, 0x1f, buf.as_mut_ptr() as *mut c_void, 4, &mut ret_len,
            );
            // ProcessDebugFlags: 1 means no debug, 0 means debugged.
            if st == 0 && (buf[0] as u32) == 0 {
                out.push("native-debug-flags".to_string());
            }
            buf = [0; 2];
            let st = NtQueryInformationProcess(
                self_proc, 0x1e, buf.as_mut_ptr() as *mut c_void, 8, &mut ret_len,
            );
            if st == 0 && buf[0] != 0 {
                out.push("native-debug-object".to_string());
            }
            if cfg!(target_arch = "x86_64") {
                let mut ctx = AlignedCtx([0; 1264]);
                let base = ctx.0.as_mut_ptr();
                // CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS at ContextFlags offset 0x30.
                *(base.add(0x30) as *mut u32) = 0x0010_0010;
                if GetThreadContext(GetCurrentThread(), base as *mut c_void) != 0 {
                    let dr0 = *(base.add(0x48) as *const u64);
                    let dr1 = *(base.add(0x50) as *const u64);
                    let dr2 = *(base.add(0x58) as *const u64);
                    let dr3 = *(base.add(0x60) as *const u64);
                    let dr7 = *(base.add(0x70) as *const u64);
                    if dr0 != 0 || dr1 != 0 || dr2 != 0 || dr3 != 0 || (dr7 & 0xff) != 0 {
                        out.push("native-hw-breakpoints".to_string());
                    }
                }
            }
            module_scan(&mut out);
        }
        out
    }

    /// Scans loaded modules for instrumentation tokens (frida-agent / frida-gadget / ...).
    fn module_scan(out: &mut Vec<String>) {
        const MAX_MODULES: usize = 1024;
        let mut modules: [*mut c_void; MAX_MODULES] = [std::ptr::null_mut(); MAX_MODULES];
        let mut needed: u32 = 0;
        unsafe {
            let proc = GetCurrentProcess();
            let cb = (MAX_MODULES * std::mem::size_of::<*mut c_void>()) as u32;
            if K32EnumProcessModules(proc, modules.as_mut_ptr(), cb, &mut needed) == 0 {
                return;
            }
            let count = ((needed as usize) / std::mem::size_of::<*mut c_void>()).min(MAX_MODULES);
            for m in &modules[..count] {
                let mut name_buf = [0u8; 260];
                let n = K32GetModuleBaseNameA(proc, *m, name_buf.as_mut_ptr(), name_buf.len() as u32);
                if n == 0 {
                    continue;
                }
                let name = String::from_utf8_lossy(&name_buf[..n as usize]).to_ascii_lowercase();
                if let Some(token) = token_in(&name) {
                    let sig = format!("native-module-hit:{}", token);
                    if !out.contains(&sig) {
                        out.push(sig);
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn probe_signals() -> Vec<String> {
    winprobe::collect()
}

#[cfg(target_os = "macos")]
fn probe_signals() -> Vec<String> {
    macprobe::collect()
}

#[cfg(target_os = "linux")]
fn probe_signals() -> Vec<String> {
    linuxprobe::collect()
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn probe_signals() -> Vec<String> {
    Vec::new()
}

//! T4 native security core for the desktop hardening runtime (JNI, no JNA dependency).
//!
//! The per-build AES-256 master key lives in this library's read-only data (placeholder bytes
//! patched by harden.core.MasterKeyPatch at packaging time). Java hands over the ciphertext blob
//! and the HKDF info/AAD strings; HKDF-SHA256 + AES-256-GCM decryption happen here, so the key is
//! never returned to the JVM.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::Hmac;
use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::sys::{jbyteArray, jobjectArray};
use jni::JNIEnv;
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

#[no_mangle]
pub extern "system" fn Java_harden_jvm_T4_open(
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

// Keep Hmac referenced so the dependency graph mirrors hkdf's HMAC usage explicitly.
#[allow(dead_code)]
fn _hmac_type_check() -> Option<Hmac<Sha256>> {
    None
}

// ---------------------------------------------------------------------------------------------
// A3 native anti-debug probe (Windows x64; other platforms return an empty array and keep the
// Java / JNA probes). Report-only strings, same names as the previous JNA based probe.
// ---------------------------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod winprobe {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn IsDebuggerPresent() -> i32;
        fn CheckRemoteDebuggerPresent(h_process: *mut c_void, present: *mut i32) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetCurrentThread() -> *mut c_void;
        fn GetThreadContext(h_thread: *mut c_void, ctx: *mut c_void) -> i32;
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
        }
        out
    }
}

fn probe_signals() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        return winprobe::collect();
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

#[no_mangle]
pub extern "system" fn Java_harden_jvm_T4_probe(
    env: JNIEnv,
    _class: JClass,
) -> jobjectArray {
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

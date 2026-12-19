package harden.jvm;

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;

import java.util.List;
import java.util.Locale;

/**
 * JNA-backed native probes (Windows / macOS). Only loaded reflectively by {@link NativeProbe}
 * when JNA is present on the classpath. Every probe is wrapped in try/catch: failure to load the
 * library or query an API simply contributes no signal.
 *
 * <p>Signals: {@code native-debugger-present}, {@code native-remote-debugger},
 * {@code native-debug-port}, {@code native-debug-flags}, {@code native-debug-object},
 * {@code native-hw-breakpoints}, {@code macos-traced}. Report-only; these names never trigger
 * any exit or data change.
 */
final class JnaProbe {
    private static final int PROCESS_DEBUG_PORT = 7;
    private static final int PROCESS_DEBUG_OBJECT_HANDLE = 0x1e;
    private static final int PROCESS_DEBUG_FLAGS = 0x1f;

    private JnaProbe() {
    }

    interface Kernel32 extends Library {
        int IsDebuggerPresent();

        boolean CheckRemoteDebuggerPresent(Pointer hProcess, IntByReference isDebuggerPresent);

        Pointer GetCurrentProcess();

        Pointer GetCurrentThread();

        int GetThreadContext(Pointer hThread, Pointer lpContext);
    }

    interface NtDll extends Library {
        int NtQueryInformationProcess(Pointer processHandle, int infoClass, Pointer info, int infoLen, IntByReference returnLength);
    }

    interface LibC extends Library {
        int sysctl(int[] name, int namelen, Pointer oldp, IntByReference oldlenp);

        int getpid();
    }

    static void collect(List<String> out) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        try {
            if (os.contains("win")) {
                windows(out);
            } else if (os.contains("mac") || os.contains("darwin")) {
                macos(out);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void windows(List<String> out) {
        Kernel32 k = Native.load("kernel32", Kernel32.class);
        try {
            if (k.IsDebuggerPresent() != 0) {
                NativeProbe.add(out, "native-debugger-present");
            }
        } catch (Throwable ignored) {
        }
        Pointer self = null;
        try {
            self = k.GetCurrentProcess();
            IntByReference remote = new IntByReference(0);
            if (k.CheckRemoteDebuggerPresent(self, remote) && remote.getValue() != 0) {
                NativeProbe.add(out, "native-remote-debugger");
            }
        } catch (Throwable ignored) {
        }
        try {
            if (self != null) {
                NtDll nt = Native.load("ntdll", NtDll.class);
                IntByReference ret = new IntByReference(0);
                Memory buf = new Memory(16);
                int st = nt.NtQueryInformationProcess(self, PROCESS_DEBUG_PORT, buf, 4, ret);
                if (st == 0 && buf.getInt(0) != 0) {
                    NativeProbe.add(out, "native-debug-port");
                }
                buf.clear();
                st = nt.NtQueryInformationProcess(self, PROCESS_DEBUG_FLAGS, buf, 4, ret);
                // ProcessDebugFlags: 1 means "no debug", 0 means debugged. Only trust status 0.
                if (st == 0 && buf.getInt(0) == 0) {
                    NativeProbe.add(out, "native-debug-flags");
                }
                buf.clear();
                st = nt.NtQueryInformationProcess(self, PROCESS_DEBUG_OBJECT_HANDLE, buf, 8, ret);
                if (st == 0 && buf.getLong(0) != 0L) {
                    NativeProbe.add(out, "native-debug-object");
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            hardwareBreakpoints(k, out);
        } catch (Throwable ignored) {
        }
    }

    /** x64 CONTEXT debug-register check (DR0-DR3 / DR7) on the current thread. */
    private static void hardwareBreakpoints(Kernel32 k, List<String> out) {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        if (!(arch.contains("amd64") || arch.contains("x86_64"))) {
            return;
        }
        // CONTEXT (AMD64) is 1232 bytes and must be 16-byte aligned (movaps inside the kernel path).
        Memory raw = new Memory(1232 + 32);
        raw.clear();
        long addr = Pointer.nativeValue(raw);
        int align = (int) ((16 - (addr & 15L)) & 15L);
        Pointer ctx = raw.share(align);
        ctx.setInt(0x30, 0x00100010); // ContextFlags = CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS
        if (k.GetThreadContext(k.GetCurrentThread(), ctx) == 0) {
            return;
        }
        long dr0 = ctx.getLong(0x48);
        long dr1 = ctx.getLong(0x50);
        long dr2 = ctx.getLong(0x58);
        long dr3 = ctx.getLong(0x60);
        long dr7 = ctx.getLong(0x70);
        if (dr0 != 0 || dr1 != 0 || dr2 != 0 || dr3 != 0 || (dr7 & 0xFFL) != 0) {
            NativeProbe.add(out, "native-hw-breakpoints");
        }
    }

    private static void macos(List<String> out) {
        LibC libc = Native.load("c", LibC.class);
        int pid = libc.getpid();
        int[] mib = { 1 /* CTL_KERN */, 14 /* KERN_PROC */, 1 /* KERN_PROC_PID */, pid };
        Memory buf = new Memory(1024);
        IntByReference len = new IntByReference(1024);
        int rc = libc.sysctl(mib, mib.length, buf, len);
        if (rc == 0 && len.getValue() >= 36) {
            int flags = buf.getInt(32); // offset of kinfo_proc.kp_proc.p_flag on 64-bit Darwin
            if ((flags & 0x00080000) != 0) { // P_TRACED
                NativeProbe.add(out, "macos-traced");
            }
        }
    }
}

package harden.jvm;

import java.util.List;

/**
 * Release-policy response for the desktop runtime.
 *
 * <p>When the generated KeyMaterial marks this build as enforcing ({@code enforce=true}, set by
 * {@code harden --enforce} and by the shipping app image), any self-check signal is:
 * <ol>
 *   <li>appended as a JSON line to the local event log (see {@link EventReporter}),</li>
 *   <li>POSTed to the build's report URL when one was baked in,</li>
 *   <li>followed by {@link Runtime#halt(int)} with exit code {@link #EXIT_CODE}.</li>
 * </ol>
 * Report-only builds never reach here and keep printing to stderr only.
 */
public final class Enforcer {
    /** Process exit code used when a hardened release build detects a signal. */
    public static final int EXIT_CODE = 87;

    private Enforcer() {
    }

    static boolean isEnforced() {
        try {
            return KeyMaterial.enforce();
        } catch (Throwable t) {
            return false;
        }
    }

    static void enforceIfEnabled(List<String> signals) {
        if (!isEnforced()) {
            return;
        }
        String json = EventReporter.buildEvent(signals);
        EventReporter.appendLocal(json);
        EventReporter.report(json);
        // halt() rather than exit(): no shutdown hooks or finalizers may keep a tampered process alive.
        Runtime.getRuntime().halt(EXIT_CODE);
    }
}

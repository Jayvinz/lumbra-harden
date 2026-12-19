package harden.jvm;

/**
 * T3-desktop static member bridge (contract class, kept by B1-desktop).
 *
 * <p>Virtualised methods that read/write static fields or call static methods do not use
 * reflection: the hardener generates, per package, one synthetic bridge class implementing this
 * interface plus small package-private helper methods inside the caller classes. Each helper
 * contains the original direct {@code GETSTATIC}/{@code PUTSTATIC}/{@code INVOKESTATIC}
 * instruction (so access control, nest-mate access, class initialisation and exception
 * propagation follow the JVM rules for the caller class), and the bridge dispatches a site index
 * to the matching helper. The VM resolves the bridge instance once and calls
 * {@link #call(int, Object[], int)} on every static member access.
 */
public interface VmBridge {
    /**
     * Executes one generated static-member site.
     *
     * @param site site index within the bridge class
     * @param regs the VM register array (arguments / the stored value are read in place)
     * @param base register index of the first argument slot (or of the stored value for writes)
     * @return the field value / method result (or {@code null} for void methods and field writes)
     */
    Object call(int site, Object[] regs, int base);
}

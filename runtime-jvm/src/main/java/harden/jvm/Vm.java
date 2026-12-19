package harden.jvm;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/**
 * T3-desktop mini-VM runtime. The hardener virtualises selected static methods into a compact
 * register-machine program stored encrypted in the container as {@code @vm/<id>} (LMBV format;
 * opcodes 1–50 are shared with the Android T3 programs, 60+ are the desktop extension). The
 * original method body is replaced by a stub that boxes its arguments (laid out by JVM local
 * slot: a long/double occupies two slots and is placed in the first) and calls
 * {@link #invoke(int, Object[])}.
 *
 * <p>Supported semantics: int arithmetic incl. IDIV/IREM and narrowing conversions, long / float /
 * double arithmetic, conversions and comparisons, simple branches, TABLESWITCH / LOOKUPSWITCH
 * (lowered by the translator), static field get/put and static method calls via reflection (with
 * class initialization, exact wrapper adaptation and original-exception propagation).
 *
 * <p>The program is decrypted on demand through {@link Container#open} (HKDF + AES-256-GCM inside
 * the T4 native core) and cached as a parsed program. Scope stays fail-closed: anything the
 * translator cannot prove safe is left untouched in the original class.
 */
public final class Vm {
    private static final int MAGIC = 0x4C4D4256; // "LMBV"
    private static final int VERSION = 1;

    static final int OP_CONST = 1;
    static final int OP_CONST_STR = 2;
    static final int OP_MOVE = 3;
    static final int OP_RETURN_VOID = 4;
    static final int OP_RETURN = 5;
    static final int OP_RETURN_OBJECT = 6;
    static final int OP_CONST_NULL = 7;
    static final int OP_ADD = 10;
    static final int OP_SUB = 11;
    static final int OP_MUL = 12;
    static final int OP_AND = 13;
    static final int OP_OR = 14;
    static final int OP_XOR = 15;
    static final int OP_SHL = 16;
    static final int OP_SHR = 17;
    static final int OP_USHR = 18;
    static final int OP_ADD_LIT = 20;
    static final int OP_SUB_LIT = 21;
    static final int OP_MUL_LIT = 22;
    static final int OP_AND_LIT = 23;
    static final int OP_OR_LIT = 24;
    static final int OP_XOR_LIT = 25;
    static final int OP_SHL_LIT = 26;
    static final int OP_SHR_LIT = 27;
    static final int OP_USHR_LIT = 28;
    static final int OP_IF_EQ = 30;
    static final int OP_IF_NE = 31;
    static final int OP_IF_LT = 32;
    static final int OP_IF_GE = 33;
    static final int OP_IF_GT = 34;
    static final int OP_IF_LE = 35;
    static final int OP_IF_EQZ = 40;
    static final int OP_IF_NEZ = 41;
    static final int OP_IF_LTZ = 42;
    static final int OP_IF_GEZ = 43;
    static final int OP_IF_GTZ = 44;
    static final int OP_IF_LEZ = 45;
    static final int OP_GOTO = 50;

    // ① int completeness
    static final int OP_DIV = 60;
    static final int OP_REM = 61;
    static final int OP_I2B = 62;
    static final int OP_I2C = 63;
    static final int OP_I2S = 64;
    static final int OP_IF_EQ_LIT = 70;
    static final int OP_IF_NE_LIT = 71;
    static final int OP_IF_LT_LIT = 72;
    static final int OP_IF_GE_LIT = 73;
    static final int OP_IF_GT_LIT = 74;
    static final int OP_IF_LE_LIT = 75;
    static final int OP_IF_ACMP_EQ = 76;
    static final int OP_IF_ACMP_NE = 77;
    static final int OP_IF_NULL = 78;
    static final int OP_IF_NONNULL = 79;

    // ② long / float / double
    static final int OP_CONST_LONG = 80;
    static final int OP_CONST_FLOAT = 81;
    static final int OP_CONST_DOUBLE = 82;
    static final int OP_I2L = 83;
    static final int OP_I2F = 84;
    static final int OP_I2D = 85;
    static final int OP_L2I = 86;
    static final int OP_L2F = 87;
    static final int OP_L2D = 88;
    static final int OP_F2I = 89;
    static final int OP_F2L = 90;
    static final int OP_F2D = 91;
    static final int OP_D2I = 92;
    static final int OP_D2L = 93;
    static final int OP_D2F = 94;
    static final int OP_LADD = 100;
    static final int OP_LSUB = 101;
    static final int OP_LMUL = 102;
    static final int OP_LDIV = 103;
    static final int OP_LREM = 104;
    static final int OP_LNEG = 105;
    static final int OP_LAND = 106;
    static final int OP_LOR = 107;
    static final int OP_LXOR = 108;
    static final int OP_LSHL = 109;
    static final int OP_LSHR = 110;
    static final int OP_LUSHR = 111;
    static final int OP_LCMP = 112;
    static final int OP_FADD = 113;
    static final int OP_FSUB = 114;
    static final int OP_FMUL = 115;
    static final int OP_FDIV = 116;
    static final int OP_FREM = 117;
    static final int OP_FNEG = 118;
    static final int OP_FCMPL = 119;
    static final int OP_FCMPG = 120;
    static final int OP_DADD = 121;
    static final int OP_DSUB = 122;
    static final int OP_DMUL = 123;
    static final int OP_DDIV = 124;
    static final int OP_DREM = 125;
    static final int OP_DNEG = 126;
    static final int OP_DCMPL = 127;
    static final int OP_DCMPG = 128;
    static final int OP_RETURN_LONG = 129;
    static final int OP_RETURN_FLOAT = 130;
    static final int OP_RETURN_DOUBLE = 131;

    // ③ static fields / static calls
    static final int OP_GETSTATIC = 140;
    static final int OP_PUTSTATIC = 141;
    static final int OP_INVOKESTATIC = 142;

    private static final Object LOCK = new Object();
    private static Program[] cache = new Program[0];

    private Vm() {
    }

    private static final class Program {
        final int regCount;
        final String[] pool;
        final int[] code; // 4 ints per instruction
        final Object[] refs; // lazily resolved Field/Method per pool entry

        Program(int regCount, String[] pool, int[] code) {
            this.regCount = regCount;
            this.pool = pool;
            this.code = code;
            this.refs = new Object[pool.length];
        }
    }

    private static Program load(int id) {
        synchronized (LOCK) {
            if (id >= 0 && id < cache.length && cache[id] != null) {
                return cache[id];
            }
        }
        Container container = Container.shared();
        byte[] plain;
        try {
            plain = container.open(
                    "@vm/" + id,
                    "lumbra-harden/v1/v/" + id,
                    "lumbra-harden/v1/av/" + id);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("harden vm: program " + id + " failed authentication", e);
        }
        if (plain == null) {
            throw new IllegalStateException("harden vm: program " + id + " is not available");
        }
        Program p = parse(plain);
        synchronized (LOCK) {
            if (id >= cache.length) {
                int n = Math.max(id + 1, cache.length * 2 + 1);
                Program[] next = new Program[n];
                System.arraycopy(cache, 0, next, 0, cache.length);
                cache = next;
            }
            if (cache[id] == null) {
                cache[id] = p;
            }
            return cache[id];
        }
    }

    private static Program parse(byte[] plain) {
        try {
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain));
            int magic = in.readInt();
            int version = in.readInt();
            if (magic != MAGIC || version != VERSION) {
                throw new IllegalStateException("harden vm: bad program header");
            }
            int regCount = in.readInt();
            int poolCount = in.readInt();
            if (regCount < 0 || regCount > 256 || poolCount < 0 || poolCount > 4096) {
                throw new IllegalStateException("harden vm: bad program dimensions");
            }
            String[] pool = new String[poolCount];
            for (int i = 0; i < poolCount; i++) {
                int len = in.readInt();
                if (len < 0 || len > 1_000_000) {
                    throw new IllegalStateException("harden vm: bad string length");
                }
                byte[] b = new byte[len];
                in.readFully(b);
                // JVM LDC string constants are interned; interning once here keeps reference
                // equality (==) and identity hashing of virtualised code identical to the JVM.
                pool[i] = new String(b, StandardCharsets.UTF_8).intern();
            }
            int codeCount = in.readInt();
            if (codeCount < 0 || codeCount > 4096) {
                throw new IllegalStateException("harden vm: bad code length");
            }
            int[] code = new int[codeCount * 4];
            for (int i = 0; i < code.length; i++) {
                code[i] = in.readInt();
            }
            return new Program(regCount, pool, code);
        } catch (IOException e) {
            throw new IllegalStateException("harden vm: truncated program", e);
        }
    }

    /** Entry point used by virtualised method stubs. Arguments are laid out by JVM local slot. */
    public static Object invoke(int id, Object[] args) {
        return execute(load(id), args);
    }

    /** Runs a decrypted VM program directly (also used by translator/interpreter tests). */
    public static Object executeProgram(byte[] plain, Object[] args) {
        return execute(parse(plain), args);
    }

    private static Object execute(Program program, Object[] args) {
        Object[] regs = new Object[program.regCount];
        if (args != null) {
            System.arraycopy(args, 0, regs, 0, Math.min(args.length, regs.length));
        }
        int[] code = program.code;
        int pc = 0;
        int count = code.length / 4;
        while (pc >= 0 && pc < count) {
            int base = pc * 4;
            int op = code[base];
            int a = code[base + 1];
            int b = code[base + 2];
            int c = code[base + 3];
            switch (op) {
                case OP_CONST:
                    regs[a] = Integer.valueOf(b);
                    pc++;
                    break;
                case OP_CONST_STR:
                    regs[a] = program.pool[b];
                    pc++;
                    break;
                case OP_CONST_NULL:
                    regs[a] = null;
                    pc++;
                    break;
                case OP_CONST_LONG:
                    regs[a] = Long.valueOf((((long) b) << 32) | (c & 0xffffffffL));
                    pc++;
                    break;
                case OP_CONST_FLOAT:
                    regs[a] = Float.valueOf(Float.intBitsToFloat(b));
                    pc++;
                    break;
                case OP_CONST_DOUBLE:
                    regs[a] = Double.valueOf(Double.longBitsToDouble((((long) b) << 32) | (c & 0xffffffffL)));
                    pc++;
                    break;
                case OP_MOVE:
                    regs[a] = regs[b];
                    pc++;
                    break;
                case OP_RETURN_VOID:
                    return null;
                case OP_RETURN:
                    return Integer.valueOf(intOf(regs[a]));
                case OP_RETURN_LONG:
                    return Long.valueOf(longOf(regs[a]));
                case OP_RETURN_FLOAT:
                    return Float.valueOf(floatOf(regs[a]));
                case OP_RETURN_DOUBLE:
                    return Double.valueOf(doubleOf(regs[a]));
                case OP_RETURN_OBJECT:
                    return regs[a];
                case OP_ADD:
                    regs[a] = Integer.valueOf(intOf(regs[b]) + intOf(regs[c]));
                    pc++;
                    break;
                case OP_SUB:
                    regs[a] = Integer.valueOf(intOf(regs[b]) - intOf(regs[c]));
                    pc++;
                    break;
                case OP_MUL:
                    regs[a] = Integer.valueOf(intOf(regs[b]) * intOf(regs[c]));
                    pc++;
                    break;
                case OP_DIV: {
                    int y = intOf(regs[c]);
                    if (y == 0) {
                        throw new ArithmeticException("/ by zero");
                    }
                    regs[a] = Integer.valueOf(intOf(regs[b]) / y);
                    pc++;
                    break;
                }
                case OP_REM: {
                    int y = intOf(regs[c]);
                    if (y == 0) {
                        throw new ArithmeticException("/ by zero");
                    }
                    regs[a] = Integer.valueOf(intOf(regs[b]) % y);
                    pc++;
                    break;
                }
                case OP_AND:
                    regs[a] = Integer.valueOf(intOf(regs[b]) & intOf(regs[c]));
                    pc++;
                    break;
                case OP_OR:
                    regs[a] = Integer.valueOf(intOf(regs[b]) | intOf(regs[c]));
                    pc++;
                    break;
                case OP_XOR:
                    regs[a] = Integer.valueOf(intOf(regs[b]) ^ intOf(regs[c]));
                    pc++;
                    break;
                case OP_SHL:
                    regs[a] = Integer.valueOf(intOf(regs[b]) << intOf(regs[c]));
                    pc++;
                    break;
                case OP_SHR:
                    regs[a] = Integer.valueOf(intOf(regs[b]) >> intOf(regs[c]));
                    pc++;
                    break;
                case OP_USHR:
                    regs[a] = Integer.valueOf(intOf(regs[b]) >>> intOf(regs[c]));
                    pc++;
                    break;
                case OP_ADD_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) + c);
                    pc++;
                    break;
                case OP_SUB_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) - c);
                    pc++;
                    break;
                case OP_MUL_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) * c);
                    pc++;
                    break;
                case OP_AND_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) & c);
                    pc++;
                    break;
                case OP_OR_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) | c);
                    pc++;
                    break;
                case OP_XOR_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) ^ c);
                    pc++;
                    break;
                case OP_SHL_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) << (c & 31));
                    pc++;
                    break;
                case OP_SHR_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) >> (c & 31));
                    pc++;
                    break;
                case OP_USHR_LIT:
                    regs[a] = Integer.valueOf(intOf(regs[b]) >>> (c & 31));
                    pc++;
                    break;
                case OP_I2B:
                    regs[a] = Integer.valueOf((byte) intOf(regs[a]));
                    pc++;
                    break;
                case OP_I2C:
                    regs[a] = Integer.valueOf((char) intOf(regs[a]));
                    pc++;
                    break;
                case OP_I2S:
                    regs[a] = Integer.valueOf((short) intOf(regs[a]));
                    pc++;
                    break;
                case OP_I2L:
                    regs[a] = Long.valueOf((long) intOf(regs[a]));
                    pc++;
                    break;
                case OP_I2F:
                    regs[a] = Float.valueOf((float) intOf(regs[a]));
                    pc++;
                    break;
                case OP_I2D:
                    regs[a] = Double.valueOf((double) intOf(regs[a]));
                    pc++;
                    break;
                case OP_L2I:
                    regs[a] = Integer.valueOf((int) longOf(regs[a]));
                    pc++;
                    break;
                case OP_L2F:
                    regs[a] = Float.valueOf((float) longOf(regs[a]));
                    pc++;
                    break;
                case OP_L2D:
                    regs[a] = Double.valueOf((double) longOf(regs[a]));
                    pc++;
                    break;
                case OP_F2I:
                    regs[a] = Integer.valueOf((int) floatOf(regs[a]));
                    pc++;
                    break;
                case OP_F2L:
                    regs[a] = Long.valueOf((long) floatOf(regs[a]));
                    pc++;
                    break;
                case OP_F2D:
                    regs[a] = Double.valueOf((double) floatOf(regs[a]));
                    pc++;
                    break;
                case OP_D2I:
                    regs[a] = Integer.valueOf((int) doubleOf(regs[a]));
                    pc++;
                    break;
                case OP_D2L:
                    regs[a] = Long.valueOf((long) doubleOf(regs[a]));
                    pc++;
                    break;
                case OP_D2F:
                    regs[a] = Float.valueOf((float) doubleOf(regs[a]));
                    pc++;
                    break;
                case OP_LADD:
                    regs[a] = Long.valueOf(longOf(regs[b]) + longOf(regs[c]));
                    pc++;
                    break;
                case OP_LSUB:
                    regs[a] = Long.valueOf(longOf(regs[b]) - longOf(regs[c]));
                    pc++;
                    break;
                case OP_LMUL:
                    regs[a] = Long.valueOf(longOf(regs[b]) * longOf(regs[c]));
                    pc++;
                    break;
                case OP_LDIV: {
                    long y = longOf(regs[c]);
                    if (y == 0L) {
                        throw new ArithmeticException("/ by zero");
                    }
                    regs[a] = Long.valueOf(longOf(regs[b]) / y);
                    pc++;
                    break;
                }
                case OP_LREM: {
                    long y = longOf(regs[c]);
                    if (y == 0L) {
                        throw new ArithmeticException("/ by zero");
                    }
                    regs[a] = Long.valueOf(longOf(regs[b]) % y);
                    pc++;
                    break;
                }
                case OP_LNEG:
                    regs[a] = Long.valueOf(-longOf(regs[a]));
                    pc++;
                    break;
                case OP_LAND:
                    regs[a] = Long.valueOf(longOf(regs[b]) & longOf(regs[c]));
                    pc++;
                    break;
                case OP_LOR:
                    regs[a] = Long.valueOf(longOf(regs[b]) | longOf(regs[c]));
                    pc++;
                    break;
                case OP_LXOR:
                    regs[a] = Long.valueOf(longOf(regs[b]) ^ longOf(regs[c]));
                    pc++;
                    break;
                case OP_LSHL:
                    regs[a] = Long.valueOf(longOf(regs[b]) << (intOf(regs[c]) & 63));
                    pc++;
                    break;
                case OP_LSHR:
                    regs[a] = Long.valueOf(longOf(regs[b]) >> (intOf(regs[c]) & 63));
                    pc++;
                    break;
                case OP_LUSHR:
                    regs[a] = Long.valueOf(longOf(regs[b]) >>> (intOf(regs[c]) & 63));
                    pc++;
                    break;
                case OP_LCMP: {
                    long x = longOf(regs[b]);
                    long y = longOf(regs[c]);
                    regs[a] = Integer.valueOf(x > y ? 1 : (x < y ? -1 : 0));
                    pc++;
                    break;
                }
                case OP_FADD:
                    regs[a] = Float.valueOf(floatOf(regs[b]) + floatOf(regs[c]));
                    pc++;
                    break;
                case OP_FSUB:
                    regs[a] = Float.valueOf(floatOf(regs[b]) - floatOf(regs[c]));
                    pc++;
                    break;
                case OP_FMUL:
                    regs[a] = Float.valueOf(floatOf(regs[b]) * floatOf(regs[c]));
                    pc++;
                    break;
                case OP_FDIV:
                    regs[a] = Float.valueOf(floatOf(regs[b]) / floatOf(regs[c]));
                    pc++;
                    break;
                case OP_FREM:
                    regs[a] = Float.valueOf(floatOf(regs[b]) % floatOf(regs[c]));
                    pc++;
                    break;
                case OP_FNEG:
                    regs[a] = Float.valueOf(-floatOf(regs[a]));
                    pc++;
                    break;
                case OP_FCMPL:
                    regs[a] = Integer.valueOf(fcmp(floatOf(regs[b]), floatOf(regs[c]), false));
                    pc++;
                    break;
                case OP_FCMPG:
                    regs[a] = Integer.valueOf(fcmp(floatOf(regs[b]), floatOf(regs[c]), true));
                    pc++;
                    break;
                case OP_DADD:
                    regs[a] = Double.valueOf(doubleOf(regs[b]) + doubleOf(regs[c]));
                    pc++;
                    break;
                case OP_DSUB:
                    regs[a] = Double.valueOf(doubleOf(regs[b]) - doubleOf(regs[c]));
                    pc++;
                    break;
                case OP_DMUL:
                    regs[a] = Double.valueOf(doubleOf(regs[b]) * doubleOf(regs[c]));
                    pc++;
                    break;
                case OP_DDIV:
                    regs[a] = Double.valueOf(doubleOf(regs[b]) / doubleOf(regs[c]));
                    pc++;
                    break;
                case OP_DREM:
                    regs[a] = Double.valueOf(doubleOf(regs[b]) % doubleOf(regs[c]));
                    pc++;
                    break;
                case OP_DNEG:
                    regs[a] = Double.valueOf(-doubleOf(regs[a]));
                    pc++;
                    break;
                case OP_DCMPL:
                    regs[a] = Integer.valueOf(dcmp(doubleOf(regs[b]), doubleOf(regs[c]), false));
                    pc++;
                    break;
                case OP_DCMPG:
                    regs[a] = Integer.valueOf(dcmp(doubleOf(regs[b]), doubleOf(regs[c]), true));
                    pc++;
                    break;
                case OP_IF_EQ:
                case OP_IF_NE:
                case OP_IF_LT:
                case OP_IF_GE:
                case OP_IF_GT:
                case OP_IF_LE: {
                    int x = intOf(regs[a]);
                    int y = intOf(regs[b]);
                    boolean take;
                    switch (op) {
                        case OP_IF_EQ: take = x == y; break;
                        case OP_IF_NE: take = x != y; break;
                        case OP_IF_LT: take = x < y; break;
                        case OP_IF_GE: take = x >= y; break;
                        case OP_IF_GT: take = x > y; break;
                        default: take = x <= y; break;
                    }
                    pc = take ? c : pc + 1;
                    break;
                }
                case OP_IF_EQZ:
                case OP_IF_NEZ:
                case OP_IF_LTZ:
                case OP_IF_GEZ:
                case OP_IF_GTZ:
                case OP_IF_LEZ: {
                    int x = intOf(regs[a]);
                    boolean take;
                    switch (op) {
                        case OP_IF_EQZ: take = x == 0; break;
                        case OP_IF_NEZ: take = x != 0; break;
                        case OP_IF_LTZ: take = x < 0; break;
                        case OP_IF_GEZ: take = x >= 0; break;
                        case OP_IF_GTZ: take = x > 0; break;
                        default: take = x <= 0; break;
                    }
                    pc = take ? b : pc + 1;
                    break;
                }
                case OP_IF_EQ_LIT:
                case OP_IF_NE_LIT:
                case OP_IF_LT_LIT:
                case OP_IF_GE_LIT:
                case OP_IF_GT_LIT:
                case OP_IF_LE_LIT: {
                    int x = intOf(regs[a]);
                    boolean take;
                    switch (op) {
                        case OP_IF_EQ_LIT: take = x == b; break;
                        case OP_IF_NE_LIT: take = x != b; break;
                        case OP_IF_LT_LIT: take = x < b; break;
                        case OP_IF_GE_LIT: take = x >= b; break;
                        case OP_IF_GT_LIT: take = x > b; break;
                        default: take = x <= b; break;
                    }
                    pc = take ? c : pc + 1;
                    break;
                }
                case OP_IF_ACMP_EQ:
                    pc = (regs[a] == regs[b]) ? c : pc + 1;
                    break;
                case OP_IF_ACMP_NE:
                    pc = (regs[a] != regs[b]) ? c : pc + 1;
                    break;
                case OP_IF_NULL:
                    pc = (regs[a] == null) ? c : pc + 1;
                    break;
                case OP_IF_NONNULL:
                    pc = (regs[a] != null) ? c : pc + 1;
                    break;
                case OP_GOTO:
                    pc = a;
                    break;
                case OP_GETSTATIC: {
                    Field f = (Field) resolveRef(program, b);
                    Object v;
                    try {
                        v = f.get(null);
                    } catch (IllegalAccessException e) {
                        throw new IllegalStateException("harden vm: cannot read " + f, e);
                    }
                    regs[a] = fromReflection(v, f.getType());
                    pc++;
                    break;
                }
                case OP_PUTSTATIC: {
                    Field f = (Field) resolveRef(program, b);
                    Object v = toReflection(regs[a], f.getType());
                    try {
                        f.set(null, v);
                    } catch (IllegalAccessException e) {
                        throw new IllegalStateException("harden vm: cannot write " + f, e);
                    }
                    pc++;
                    break;
                }
                case OP_INVOKESTATIC: {
                    Method m = (Method) resolveRef(program, b);
                    Class<?>[] pt = m.getParameterTypes();
                    Object[] callArgs = new Object[pt.length];
                    int off = 0;
                    for (int i = 0; i < pt.length; i++) {
                        Class<?> t = pt[i];
                        callArgs[i] = toReflection(regs[a + off], t);
                        off += (t == long.class || t == double.class) ? 2 : 1;
                    }
                    Object result;
                    try {
                        result = m.invoke(null, callArgs);
                    } catch (InvocationTargetException e) {
                        Throwable cause = e.getCause() != null ? e.getCause() : e;
                        throw Vm.<RuntimeException>sneakyThrow(cause);
                    } catch (IllegalAccessException e) {
                        throw new IllegalStateException("harden vm: cannot invoke " + m, e);
                    }
                    Class<?> rt = m.getReturnType();
                    if (rt != void.class) {
                        regs[a] = fromReflection(result, rt);
                    }
                    pc++;
                    break;
                }
                default:
                    throw new IllegalStateException("harden vm: bad opcode " + op);
            }
        }
        throw new IllegalStateException("harden vm: program fell off the end");
    }

    // ---------------------------------------------------------------------------------------
    // Static member resolution (static fields / static method calls)
    // ---------------------------------------------------------------------------------------

    private static Object resolveRef(Program p, int idx) {
        Object cached = p.refs[idx];
        if (cached != null) {
            return cached;
        }
        String s = p.pool[idx];
        if (s.length() < 5 || s.charAt(0) != '\u0001') {
            throw new IllegalStateException("harden vm: bad member reference");
        }
        String[] parts = s.split("\u0001", -1);
        if (parts.length != 5) {
            throw new IllegalStateException("harden vm: bad member reference");
        }
        String kind = parts[1];
        String owner = parts[2];
        String name = parts[3];
        String desc = parts[4];
        Object resolved;
        if ("F".equals(kind)) {
            resolved = resolveField(owner, name);
        } else if ("M".equals(kind)) {
            resolved = resolveMethod(owner, name, desc);
        } else {
            throw new IllegalStateException("harden vm: bad member reference kind");
        }
        p.refs[idx] = resolved;
        return resolved;
    }

    private static Class<?> loadClass(String internalName) throws ClassNotFoundException {
        String dot = internalName.replace('/', '.');
        ClassLoader own = Vm.class.getClassLoader();
        try {
            return Class.forName(dot, false, own);
        } catch (ClassNotFoundException e) {
            // Fall back to the thread context loader (tests / container-managed app class loaders).
            ClassLoader tccl = Thread.currentThread().getContextClassLoader();
            if (tccl != null && tccl != own) {
                return Class.forName(dot, false, tccl);
            }
            throw e;
        }
    }

    private static Field resolveField(String owner, String name) {
        Class<?> cls;
        try {
            cls = loadClass(owner);
        } catch (ClassNotFoundException e) {
            throw new NoClassDefFoundError(owner.replace('/', '.'));
        }
        Field f = findField(cls, name);
        if (f == null) {
            throw new NoSuchFieldError(owner.replace('/', '.') + "." + name);
        }
        ensureInitialized(f.getDeclaringClass());
        makeAccessible(f);
        return f;
    }

    private static Field findField(Class<?> cls, String name) {
        try {
            return cls.getDeclaredField(name);
        } catch (NoSuchFieldException ignored) {
            // search interfaces, then superclass (JVMS 5.4.3.2)
        }
        for (Class<?> itf : cls.getInterfaces()) {
            Field f = findField(itf, name);
            if (f != null) {
                return f;
            }
        }
        Class<?> sup = cls.getSuperclass();
        return sup == null ? null : findField(sup, name);
    }

    private static Method resolveMethod(String owner, String name, String desc) {
        Class<?> cls;
        try {
            cls = loadClass(owner);
        } catch (ClassNotFoundException e) {
            throw new NoClassDefFoundError(owner.replace('/', '.'));
        }
        Method m = findStaticMethod(cls, name, desc);
        if (m == null) {
            throw new NoSuchMethodError(owner.replace('/', '.') + "." + name + desc);
        }
        ensureInitialized(m.getDeclaringClass());
        makeAccessible(m);
        return m;
    }

    private static Method findStaticMethod(Class<?> cls, String name, String desc) {
        for (Method m : cls.getDeclaredMethods()) {
            if (Modifier.isStatic(m.getModifiers())
                    && m.getName().equals(name)
                    && methodDescriptor(m).equals(desc)) {
                return m;
            }
        }
        Class<?> sup = cls.getSuperclass();
        if (sup != null) {
            Method m = findStaticMethod(sup, name, desc);
            if (m != null) {
                return m;
            }
        }
        for (Class<?> itf : cls.getInterfaces()) {
            Method m = findStaticMethod(itf, name, desc);
            if (m != null) {
                return m;
            }
        }
        return null;
    }

    private static String methodDescriptor(Method m) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> p : m.getParameterTypes()) {
            sb.append(typeDescriptor(p));
        }
        sb.append(')').append(typeDescriptor(m.getReturnType()));
        return sb.toString();
    }

    private static String typeDescriptor(Class<?> c) {
        if (c == void.class) return "V";
        if (c == boolean.class) return "Z";
        if (c == byte.class) return "B";
        if (c == char.class) return "C";
        if (c == short.class) return "S";
        if (c == int.class) return "I";
        if (c == long.class) return "J";
        if (c == float.class) return "F";
        if (c == double.class) return "D";
        if (c.isArray()) return c.getName().replace('.', '/');
        return "L" + c.getName().replace('.', '/') + ";";
    }

    private static void ensureInitialized(Class<?> declaring) {
        try {
            Class.forName(declaring.getName(), true, declaring.getClassLoader());
        } catch (ClassNotFoundException e) {
            throw new NoClassDefFoundError(declaring.getName());
        }
    }

    private static void makeAccessible(AccessibleObject member) {
        try {
            if (!member.canAccess(null)) {
                member.setAccessible(true);
            }
        } catch (RuntimeException ignored) {
            // e.g. module encapsulation for JDK internals; let the actual access fail naturally.
        }
    }

    // ---------------------------------------------------------------------------------------
    // Value adaptation between VM registers (int-like = Integer) and reflection types
    // ---------------------------------------------------------------------------------------

    private static Object fromReflection(Object v, Class<?> type) {
        if (type == boolean.class || type == byte.class || type == short.class
                || type == char.class || type == int.class) {
            return Integer.valueOf(intOf(v));
        }
        return v;
    }

    private static Object toReflection(Object v, Class<?> type) {
        if (type == boolean.class) return Boolean.valueOf(intOf(v) != 0);
        if (type == byte.class) return Byte.valueOf((byte) intOf(v));
        if (type == short.class) return Short.valueOf((short) intOf(v));
        if (type == char.class) return Character.valueOf((char) intOf(v));
        if (type == int.class) return Integer.valueOf(intOf(v));
        if (type == long.class) return Long.valueOf(longOf(v));
        if (type == float.class) return Float.valueOf(floatOf(v));
        if (type == double.class) return Double.valueOf(doubleOf(v));
        return v;
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> RuntimeException sneakyThrow(Throwable t) throws T {
        throw (T) t;
    }

    // ---------------------------------------------------------------------------------------
    // Typed register accessors
    // ---------------------------------------------------------------------------------------

    private static int intOf(Object o) {
        if (o instanceof Integer) {
            return ((Integer) o).intValue();
        }
        if (o instanceof Boolean) {
            return ((Boolean) o).booleanValue() ? 1 : 0;
        }
        if (o instanceof Character) {
            return ((Character) o).charValue();
        }
        if (o instanceof Number) {
            return ((Number) o).intValue();
        }
        if (o == null) {
            return 0;
        }
        throw new IllegalStateException("harden vm: expected int register, got " + o.getClass().getName());
    }

    private static long longOf(Object o) {
        if (o instanceof Long) {
            return ((Long) o).longValue();
        }
        if (o == null) {
            throw new NullPointerException("harden vm: null long register");
        }
        throw new IllegalStateException("harden vm: expected long register, got " + o.getClass().getName());
    }

    private static float floatOf(Object o) {
        if (o instanceof Float) {
            return ((Float) o).floatValue();
        }
        if (o == null) {
            throw new NullPointerException("harden vm: null float register");
        }
        throw new IllegalStateException("harden vm: expected float register, got " + o.getClass().getName());
    }

    private static double doubleOf(Object o) {
        if (o instanceof Double) {
            return ((Double) o).doubleValue();
        }
        if (o == null) {
            throw new NullPointerException("harden vm: null double register");
        }
        throw new IllegalStateException("harden vm: expected double register, got " + o.getClass().getName());
    }

    private static int fcmp(float x, float y, boolean nanHigh) {
        if (Float.isNaN(x) || Float.isNaN(y)) {
            return nanHigh ? 1 : -1;
        }
        if (x > y) {
            return 1;
        }
        if (x < y) {
            return -1;
        }
        return 0;
    }

    private static int dcmp(double x, double y, boolean nanHigh) {
        if (Double.isNaN(x) || Double.isNaN(y)) {
            return nanHigh ? 1 : -1;
        }
        if (x > y) {
            return 1;
        }
        if (x < y) {
            return -1;
        }
        return 0;
    }
}

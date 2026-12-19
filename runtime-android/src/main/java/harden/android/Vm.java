package harden.android;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * T3 mini-VM runtime. The hardener virtualises a small, strictly whitelisted set of tiny static
 * methods (pure int/string arithmetic, short branches) into a compact register bytecode stored
 * encrypted in the container ("@vm/&lt;id&gt;" entries, decrypted on demand via T4). The original
 * method body is replaced by a stub that boxes its arguments and calls {@link #invoke(int, Object[])}.
 *
 * <p>Scope is deliberately small: only instructions the translator can prove safe are accepted;
 * anything else (fields, objects, invokes, exceptions, switches) is left untouched in the dex.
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

    private static final Object LOCK = new Object();
    private static byte[][] blobs;
    private static byte[][] salts;
    private static Program[] cache;

    private Vm() {
    }

    /** Registers the raw encrypted program bytes seen by the container reader. */
    static void register(int index, byte[] blob, byte[] salt) {
        synchronized (LOCK) {
            if (blobs == null) {
                blobs = new byte[index + 1][];
                salts = new byte[index + 1][];
                cache = new Program[index + 1];
            } else if (index >= blobs.length) {
                int n = Math.max(index + 1, blobs.length * 2);
                byte[][] nb = new byte[n][];
                byte[][] ns = new byte[n][];
                Program[] nc = new Program[n];
                System.arraycopy(blobs, 0, nb, 0, blobs.length);
                System.arraycopy(salts, 0, ns, 0, salts.length);
                System.arraycopy(cache, 0, nc, 0, cache.length);
                blobs = nb;
                salts = ns;
                cache = nc;
            }
            if (blobs[index] == null) {
                blobs[index] = blob;
                salts[index] = salt;
            }
        }
    }

    private static final class Program {
        final int regCount;
        final String[] pool;
        final int[] code; // 4 ints per instruction

        Program(int regCount, String[] pool, int[] code) {
            this.regCount = regCount;
            this.pool = pool;
            this.code = code;
        }
    }

    private static Program load(int id) {
        Program p;
        byte[] blob;
        byte[] salt;
        synchronized (LOCK) {
            if (cache != null && id >= 0 && id < cache.length && cache[id] != null) {
                return cache[id];
            }
            if (blobs == null || id < 0 || id >= blobs.length || blobs[id] == null) {
                throw new IllegalStateException("harden vm: program " + id + " is not available");
            }
            blob = blobs[id];
            salt = salts[id];
        }
        byte[] plain = T4.decryptVm(id, blob, salt);
        p = parse(plain);
        synchronized (LOCK) {
            if (cache != null && id < cache.length) {
                cache[id] = p;
            }
        }
        return p;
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
                byte[] b = new byte[len];
                in.readFully(b);
                pool[i] = new String(b, StandardCharsets.UTF_8);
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

    /** Entry point used by virtualised method stubs. Arguments are boxed Integer/String values. */
    public static Object invoke(int id, Object[] args) {
        return execute(load(id), args);
    }

    /** Runs a decrypted VM program directly (also used by JVM translator/interpreter tests). */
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
                case OP_MOVE:
                    regs[a] = regs[b];
                    pc++;
                    break;
                case OP_RETURN_VOID:
                    return null;
                case OP_RETURN:
                    return Integer.valueOf(intOf(regs[a]));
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
                case OP_GOTO:
                    pc = a;
                    break;
                default:
                    throw new IllegalStateException("harden vm: bad opcode " + op);
            }
        }
        throw new IllegalStateException("harden vm: program fell off the end");
    }

    private static int intOf(Object o) {
        if (o instanceof Integer) {
            return ((Integer) o).intValue();
        }
        if (o instanceof Boolean) {
            return ((Boolean) o).booleanValue() ? 1 : 0;
        }
        if (o instanceof Number) {
            return ((Number) o).intValue();
        }
        if (o == null) {
            return 0;
        }
        throw new IllegalStateException("harden vm: expected int register, got " + o.getClass().getName());
    }
}

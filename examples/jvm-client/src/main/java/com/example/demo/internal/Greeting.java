package com.example.demo.internal;

/** Protected class: moved into the encrypted container; its string literal goes to the vault. */
public final class Greeting {
    private Greeting() {
    }

    public static String message() {
        return "hello from inside the encrypted container";
    }

    /** Eligible for T3-desktop: pure int arithmetic + loop, rewritten to a Vm.invoke stub. */
    public static int checksum(int n) {
        int h = 0x51;
        for (int i = 0; i < n; i++) {
            h = (h * 31 + i) ^ (h >>> 3);
        }
        return h;
    }
}

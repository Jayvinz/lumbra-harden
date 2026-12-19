package com.example.demo.internal;

/** Protected class: moved into the encrypted container; its string literal goes to the vault. */
public final class Greeting {
    private Greeting() {
    }

    public static String message() {
        return "hello from inside the encrypted container";
    }
}

package com.example.demo.internal.keep;

/** Excluded by `excludes`: stays as a plain class in the hardened jar. */
public final class PublicApi {
    private PublicApi() {
    }

    public static String banner() {
        return "open api stays readable";
    }
}

package com.example.demo;

import com.example.demo.internal.Greeting;
import com.example.demo.internal.keep.PublicApi;

public final class Main {
    public static void main(String[] args) {
        System.out.println(Greeting.message());
        System.out.println("checksum=" + Greeting.checksum(9));
        System.out.println(PublicApi.banner());
    }
}

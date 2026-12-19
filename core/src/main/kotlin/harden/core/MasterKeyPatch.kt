package harden.core

/**
 * T4 native key embedding: the prebuilt native libraries carry a unique 32-byte placeholder for
 * the per-build AES-256 master key; the hardener replaces it with the build's random key before
 * the library is written into the APK or host jar. The key therefore never exists in Java/Dalvik
 * KeyMaterial; the runtime's native crypto core reads it from its own .rodata.
 */
object MasterKeyPatch {
    const val MASTER_LEN = 32

    /** 32-byte placeholder compiled into harden/native/android/harden.c. */
    val ANDROID_PLACEHOLDER: ByteArray = "LUMBRA-HARDEN-MASTER-KEY-000000!".toByteArray(Charsets.US_ASCII)

    /** 32-byte placeholder compiled into the desktop harden-t4 native library. */
    val DESKTOP_PLACEHOLDER: ByteArray = "LUMBRA-HARDEN-MASTER-KEY-DESKTOP".toByteArray(Charsets.US_ASCII)

    init {
        require(ANDROID_PLACEHOLDER.size == MASTER_LEN) { "android placeholder must be 32 bytes" }
        require(DESKTOP_PLACEHOLDER.size == MASTER_LEN) { "desktop placeholder must be 32 bytes" }
    }

    fun patch(library: ByteArray, master: ByteArray, placeholder: ByteArray = ANDROID_PLACEHOLDER): ByteArray {
        require(master.size == MASTER_LEN) { "master key must be 32 bytes" }
        require(placeholder.size == MASTER_LEN) { "placeholder must be 32 bytes" }
        var found = -1
        for (i in 0..library.size - placeholder.size) {
            if (regionMatches(library, i, placeholder)) {
                check(found < 0) { "native library contains more than one master-key placeholder; refusing to patch" }
                found = i
            }
        }
        check(found >= 0) { "native library does not contain the master-key placeholder (stale prebuilt library?)" }
        val out = library.copyOf()
        System.arraycopy(master, 0, out, found, MASTER_LEN)
        return out
    }

    private fun regionMatches(haystack: ByteArray, offset: Int, needle: ByteArray): Boolean {
        for (j in needle.indices) {
            if (haystack[offset + j] != needle[j]) return false
        }
        return true
    }
}

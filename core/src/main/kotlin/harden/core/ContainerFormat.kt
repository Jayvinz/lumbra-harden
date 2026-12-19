package harden.core

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/**
 * Writer for the v1 container. The layout is documented once in harden.jvm.Container and parsed
 * independently by harden.jvm.Container (desktop) and harden.android.Container (Android); all
 * three must agree, and ContainerFormatTest round-trips through the real runtime reader.
 */
object ContainerFormat {
    val MAGIC: ByteArray = "LMBHARD1".toByteArray(Charsets.US_ASCII)
    const val VERSION = 1
    const val STRINGS_ENTRY = "@strings"
    const val DEX_ENTRY = "@dex"
    const val VM_PREFIX = "@vm/"
    const val CLASS_INFO_PREFIX = "lumbra-harden/v1/c/"
    const val CLASS_AAD_PREFIX = "lumbra-harden/v1/a/"
    const val STRINGS_INFO = "lumbra-harden/v1/s"
    const val STRINGS_AAD = "lumbra-harden/v1/as"
    const val DEX_INFO = "lumbra-harden/v1/d"
    const val DEX_AAD = "lumbra-harden/v1/ad"
    const val VM_INFO_PREFIX = "lumbra-harden/v1/v/"
    const val VM_AAD_PREFIX = "lumbra-harden/v1/av/"
}

class ContainerWriter(private val master: ByteArray) {
    val salt: ByteArray = Crypto.randomBytes(16)
    private val entries = LinkedHashMap<String, ByteArray>()

    init {
        require(master.size == 32) { "master key must be 32 bytes" }
    }

    /** Encrypts and stores one entry under HKDF(master, salt, info) with the given AAD. */
    fun put(name: String, plain: ByteArray, info: String, aad: String) {
        val nonce = Crypto.randomBytes(12)
        val key = Crypto.hkdf(master, salt, info, 32)
        val ct = Crypto.seal(key, nonce, plain, aad.toByteArray(Charsets.UTF_8))
        val blob = ByteArrayOutputStream(12 + ct.size)
        blob.write(nonce)
        blob.write(ct)
        entries[name] = blob.toByteArray()
    }

    fun putClass(internalName: String, classBytes: ByteArray) {
        put(
            internalName, classBytes,
            ContainerFormat.CLASS_INFO_PREFIX + internalName,
            ContainerFormat.CLASS_AAD_PREFIX + internalName,
        )
    }

    fun putStrings(table: ByteArray) {
        put(ContainerFormat.STRINGS_ENTRY, table, ContainerFormat.STRINGS_INFO, ContainerFormat.STRINGS_AAD)
    }

    fun putDex(pack: ByteArray) {
        put(ContainerFormat.DEX_ENTRY, pack, ContainerFormat.DEX_INFO, ContainerFormat.DEX_AAD)
    }

    val entryCount: Int get() = entries.size

    fun toByteArray(): ByteArray {
        val bytes = ByteArrayOutputStream()
        val out = DataOutputStream(bytes)
        out.write(ContainerFormat.MAGIC)
        out.writeByte(ContainerFormat.VERSION)
        out.writeByte(0) // flags
        out.writeShort(0) // reserved
        out.write(salt)
        out.writeInt(entries.size)
        for ((name, blob) in entries) {
            val nameBytes = name.toByteArray(Charsets.UTF_8)
            require(nameBytes.size <= 0xFFFF) { "container entry name too long: $name" }
            out.writeShort(nameBytes.size)
            out.write(nameBytes)
            out.writeInt(blob.size)
            out.write(blob)
        }
        out.flush()
        return bytes.toByteArray()
    }
}

/** Build-side reader, used by tests and by `harden inspect`-style debugging. */
object ContainerReader {
    class Entry(val name: String, val blob: ByteArray)

    fun parse(data: ByteArray): Pair<ByteArray, List<Entry>> {
        var p = 0
        fun u8(): Int = data[p++].toInt() and 0xFF
        fun u16(): Int = (u8() shl 8) or u8()
        fun u32(): Int = (u16() shl 16) or u16()
        val magic = data.copyOfRange(p, p + 8); p += 8
        require(magic.contentEquals(ContainerFormat.MAGIC)) { "bad container magic" }
        require(u8() == ContainerFormat.VERSION) { "unsupported container version" }
        u8(); u16()
        val salt = data.copyOfRange(p, p + 16); p += 16
        val count = u32()
        val out = ArrayList<Entry>(count)
        repeat(count) {
            val nameLen = u16()
            val name = String(data, p, nameLen, Charsets.UTF_8); p += nameLen
            val blobLen = u32()
            val blob = data.copyOfRange(p, p + blobLen); p += blobLen
            out.add(Entry(name, blob))
        }
        require(p == data.size) { "trailing bytes in container" }
        return salt to out
    }

    fun open(master: ByteArray, salt: ByteArray, blob: ByteArray, info: String, aad: String): ByteArray {
        val nonce = blob.copyOfRange(0, 12)
        val ct = blob.copyOfRange(12, blob.size)
        val key = Crypto.hkdf(master, salt, info, 32)
        return Crypto.open(key, nonce, ct, aad.toByteArray(Charsets.UTF_8))
    }

    fun openClass(master: ByteArray, salt: ByteArray, entry: Entry): ByteArray =
        open(master, salt, entry.blob, ContainerFormat.CLASS_INFO_PREFIX + entry.name, ContainerFormat.CLASS_AAD_PREFIX + entry.name)
}

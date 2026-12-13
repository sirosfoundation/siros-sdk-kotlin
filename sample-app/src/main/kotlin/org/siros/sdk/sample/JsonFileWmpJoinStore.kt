// Copyright 2026 SIROS Foundation. BSD-2-Clause License.
package org.siros.sdk.sample

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.siros.sdk.wallet.WmpJoinRecord

/** Encryption boundary kept small so persistence and migration are JVM-testable. */
internal interface WmpJoinCipher {
    fun encrypt(plaintext: ByteArray): ByteArray
    fun decrypt(ciphertext: ByteArray): ByteArray
}

/** AES-GCM with a non-exportable Android-Keystore key and a fresh IV per write. */
private class AndroidWmpJoinCipher : WmpJoinCipher {
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            generateKey()
        }
    }

    override fun encrypt(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val iv = cipher.iv
        val encrypted = cipher.doFinal(plaintext)
        require(iv.size == IV_BYTES && encrypted.size <= Int.MAX_VALUE - IV_BYTES - 1)
        return ByteArray(1 + iv.size + encrypted.size).also {
            it[0] = iv.size.toByte()
            iv.copyInto(it, 1)
            encrypted.copyInto(it, 1 + iv.size)
        }
    }

    override fun decrypt(ciphertext: ByteArray): ByteArray {
        require(ciphertext.size > 1 + IV_BYTES + TAG_BYTES && ciphertext[0].toInt() == IV_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BYTES * 8, ciphertext, 1, IV_BYTES))
        return cipher.doFinal(ciphertext, 1 + IV_BYTES, ciphertext.size - 1 - IV_BYTES)
    }

    private companion object {
        const val KEY_ALIAS = "siros.sample.wmp-joins.v1"
        const val IV_BYTES = 12
        const val TAG_BYTES = 16
    }
}

/**
 * Joined-group persistence encrypted under an Android-Keystore-wrapped key.
 * Resumption tokens and dynamic client secrets never appear in plaintext files.
 * The legacy `wmp-joins.json` is migrated on construction and deleted only after
 * the encrypted replacement has been written successfully.
 */
class JsonFileWmpJoinStore internal constructor(
    private val dir: File,
    private val cipher: WmpJoinCipher,
) {
    constructor(context: Context) : this(context.filesDir, AndroidWmpJoinCipher())

    private val file = File(dir, "wmp-joins.enc")
    private val legacyFile = File(dir, "wmp-joins.json")
    private val json = Json { ignoreUnknownKeys = true }
    private val lock = Any()

    @Serializable
    private data class Stored(
        val providerUrl: String,
        val sendUrl: String,
        val sseUrl: String,
        val sessionId: String,
        val resumptionToken: String,
        val groupId: String? = null,
        val groupName: String? = null,
        val asClientId: String? = null,
        val asClientSecret: String? = null,
    ) {
        fun record() = WmpJoinRecord(
            providerUrl, sendUrl, sseUrl, sessionId, resumptionToken,
            groupId, groupName, asClientId, asClientSecret,
        )
    }

    @Serializable
    private data class Doc(val joins: List<Stored> = emptyList())

    init {
        synchronized(lock) { read() }
    }

    private fun read(): Doc {
        if (file.isFile) {
            return try {
                json.decodeFromString(Doc.serializer(), String(cipher.decrypt(file.readBytes()), Charsets.UTF_8))
            } catch (_: Exception) {
                Doc()
            }
        }
        if (!legacyFile.isFile) return Doc()
        val legacy = try {
            json.decodeFromString(Doc.serializer(), legacyFile.readText())
        } catch (_: Exception) {
            null
        }
        if (legacy != null) {
            // write() re-reads state in normal operations; this dedicated path
            // avoids recursion while constructing/migrating the store.
            writeEncrypted(legacy)
            if (file.isFile) legacyFile.delete()
        } else {
            // Do not leave a partially readable plaintext token file behind.
            legacyFile.delete()
        }
        return legacy ?: Doc()
    }

    private fun writeEncrypted(state: Doc) {
        dir.mkdirs()
        val plaintext = json.encodeToString(Doc.serializer(), state).toByteArray(Charsets.UTF_8)
        val tmp = File(dir, file.name + ".tmp")
        tmp.writeBytes(cipher.encrypt(plaintext))
        if (!tmp.renameTo(file)) {
            if (!file.delete() && file.exists()) throw java.io.IOException("cannot replace encrypted WMP join store")
            if (!tmp.renameTo(file)) throw java.io.IOException("cannot install encrypted WMP join store")
        }
    }

    private fun write(state: Doc) = synchronized(lock) {
        writeEncrypted(state)
        legacyFile.delete()
    }

    fun load(): List<WmpJoinRecord> = synchronized(lock) { read().joins.map { it.record() } }

    fun save(record: WmpJoinRecord) = synchronized(lock) {
        val state = read()
        val stored = Stored(
            record.providerUrl, record.sendUrl, record.sseUrl, record.sessionId,
            record.resumptionToken, record.groupId, record.groupName,
            record.asClientId, record.asClientSecret,
        )
        write(state.copy(joins = state.joins.filter { it.providerUrl != record.providerUrl } + stored))
    }

    fun remove(providerUrl: String) = synchronized(lock) {
        val state = read()
        write(state.copy(joins = state.joins.filter { it.providerUrl != providerUrl }))
    }

    fun clear() = synchronized(lock) {
        file.delete()
        legacyFile.delete()
        File(dir, file.name + ".tmp").delete()
        Unit
    }
}

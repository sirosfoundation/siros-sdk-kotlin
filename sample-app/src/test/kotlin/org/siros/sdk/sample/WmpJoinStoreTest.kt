package org.siros.sdk.sample

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.siros.sdk.wallet.WmpJoinRecord
import java.io.File

class WmpJoinStoreTest {
    /** Deterministic test cipher: the persistence tests do not need Android Keystore. */
    private val testCipher = object : WmpJoinCipher {
        override fun encrypt(plaintext: ByteArray) = byteArrayOf(0x53, 0x57, 0x4a, 0x31) + plaintext.reversedArray()
        override fun decrypt(ciphertext: ByteArray): ByteArray {
            require(ciphertext.take(4).toByteArray().contentEquals(byteArrayOf(0x53, 0x57, 0x4a, 0x31)))
            return ciphertext.drop(4).toByteArray().reversedArray()
        }
    }

    private fun store(dir: File) = JsonFileWmpJoinStore(dir, testCipher)

    @Test
    fun aJoinedGroupAndItsLatestTokenRoundTrip() {
        val dir = File(System.getProperty("java.io.tmpdir"), "wmp-join-store-test-${System.nanoTime()}")
        dir.mkdirs()
        try {
            val store = store(dir)
            val record = WmpJoinRecord(
                providerUrl = "https://relay.example.com",
                sendUrl = "https://relay.example.com/wmp",
                sseUrl = "https://relay.example.com/wmp/events",
                sessionId = "ses-group-1",
                resumptionToken = "token-1",
                groupId = "group-1",
                groupName = "Echo re-run",
                asClientId = "client-from-the-original-join",
                asClientSecret = "client-secret",
            )
            store.save(record)

            // A resume rotates the token; the next restore must use the new one.
            store.save(record.copy(resumptionToken = "token-2"))
            val storedBytes = File(dir, "wmp-joins.enc").readBytes().toString(Charsets.ISO_8859_1)
            org.junit.Assert.assertFalse("resumption tokens must not be stored as plaintext", "token-2" in storedBytes)
            org.junit.Assert.assertFalse("dynamic client secrets must not be stored as plaintext", "client-secret" in storedBytes)

            val loaded = store(dir).load()
            assertEquals(1, loaded.size)
            assertEquals("token-2", loaded.single().resumptionToken)
            assertEquals("Echo re-run", loaded.single().groupName)
            assertEquals("client-from-the-original-join", loaded.single().asClientId)
            assertEquals("client-secret", loaded.single().asClientSecret)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun aRecordFromBeforeClientPersistenceStillLoads() {
        val dir = File(System.getProperty("java.io.tmpdir"), "wmp-join-store-legacy-${System.nanoTime()}")
        dir.mkdirs()
        try {
            File(dir, "wmp-joins.json").writeText(
                """{"joins":[{"providerUrl":"https://sirosid-gdc-wmp-mcp.fly.dev","sendUrl":"https://sirosid-gdc-wmp-mcp.fly.dev/wmp","sseUrl":"https://sirosid-gdc-wmp-mcp.fly.dev/wmp/events","sessionId":"ses-89e292333cb81607734436da10c57784","resumptionToken":"stored-token","groupId":"ses-fedd4da1804e7cb6f26e5cdcd245de6c","groupName":"meadow-mirage"}]}""",
            )
            val record = store(dir).load().single()
            assertEquals("ses-89e292333cb81607734436da10c57784", record.sessionId)
            assertEquals("stored-token", record.resumptionToken)
            assertEquals(null, record.asClientId)
            assertEquals(null, record.asClientSecret)
            org.junit.Assert.assertFalse("the plaintext legacy file must be removed after migration", File(dir, "wmp-joins.json").exists())
            assertTrue(File(dir, "wmp-joins.enc").isFile)
        } finally {
            dir.deleteRecursively()
        }
    }
}

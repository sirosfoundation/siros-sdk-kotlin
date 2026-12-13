// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials

/**
 * Lossless internal representation of a structured DCQL claim path in the
 * keystore's legacy `List<String>` disclosure-selection API.
 *
 * Plain strings remain supported as legacy leaf-name selections. New wallet
 * paths are encoded with a prefix and length-delimited segments, so neither
 * dots, slashes, colons nor namespaces can be confused with path separators.
 */
object DisclosureClaimPath {
    private const val PREFIX = "dcql-path-v1:"

    fun encode(path: List<String>): String {
        require(path.isNotEmpty()) { "A disclosure claim path cannot be empty" }
        return PREFIX + path.joinToString(separator = "") { "${it.length}:$it" }
    }

    /** Returns null for a legacy, unencoded leaf-name selection. */
    fun decode(value: String): List<String>? {
        if (!value.startsWith(PREFIX)) return null
        val encoded = value.substring(PREFIX.length)
        val result = mutableListOf<String>()
        var offset = 0
        while (offset < encoded.length) {
            val colon = encoded.indexOf(':', offset)
            if (colon < 0) return null
            val length = encoded.substring(offset, colon).toIntOrNull()?.takeIf { it >= 0 } ?: return null
            val start = colon + 1
            val end = start + length
            if (end > encoded.length) return null
            result += encoded.substring(start, end)
            offset = end
        }
        return result.takeIf { it.isNotEmpty() }
    }
}

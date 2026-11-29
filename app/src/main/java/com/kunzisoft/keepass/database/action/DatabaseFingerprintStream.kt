/*
 * Copyright 2019 Jeremy Jamet / Kunzisoft.
 *     
 * This file is part of KeePassDX.
 *
 *  KeePassDX is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  KeePassDX is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with KeePassDX.  If not, see <http://www.gnu.org/licenses/>.
 *
 */
package com.kunzisoft.keepass.database.action

import java.io.InputStream
import java.security.DigestInputStream
import java.security.MessageDigest

internal fun ByteArray.toFingerprintHex(): String =
    joinToString("") { "%02x".format(it.toInt() and 0xff) }

internal fun fingerprintStream(stream: InputStream): String {
    val digest = MessageDigest.getInstance("SHA-256")
    val buffer = ByteArray(64 * 1024)
    while (true) {
        val count = stream.read(buffer)
        if (count < 0) break
        if (count > 0) digest.update(buffer, 0, count)
    }
    return digest.digest().toFingerprintHex()
}

/** Capture the same encrypted bytes consumed by the loader, including skipped/trailing bytes. */
internal class FingerprintedDatabaseInput(source: InputStream) :
    DigestInputStream(source, MessageDigest.getInstance("SHA-256")) {
    var fingerprint: String? = null
        private set
    private var closed = false

    override fun skip(n: Long): Long {
        if (n <= 0) return 0
        val buffer = ByteArray(minOf(n, 8192L).toInt())
        var remaining = n
        while (remaining > 0) {
            val count = read(buffer, 0, minOf(remaining, buffer.size.toLong()).toInt())
            if (count <= 0) break
            remaining -= count
        }
        return n - remaining
    }

    override fun close() {
        if (closed) return
        closed = true
        try {
            val buffer = ByteArray(8192)
            while (read(buffer, 0, buffer.size) >= 0) { /* include unread encrypted tail */ }
            fingerprint = messageDigest.digest().toFingerprintHex()
        } catch (_: Exception) {
            // No trustworthy baseline; disable automatic observer reload until the next load.
            fingerprint = null
        } finally {
            super.close()
        }
    }
}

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
package com.kunzisoft.keepass.database

import com.kunzisoft.keepass.database.action.FingerprintedDatabaseInput
import com.kunzisoft.keepass.database.action.fingerprintStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class DatabaseContentFingerprintTest {
    @Test fun localSaveAndDelayedOldProviderBytesAreNotRemoteChanges() {
        val state = DatabaseContentFingerprint()
        assertEquals(DatabaseContentFingerprint.Change.UNKNOWN, state.classify("A"))
        state.loaded("A")
        assertEquals(DatabaseContentFingerprint.Change.SAME, state.classify("A"))
        state.saved("B")
        assertEquals(DatabaseContentFingerprint.Change.SAME, state.classify("B"))
        assertEquals(DatabaseContentFingerprint.Change.PREVIOUS_LOCAL, state.classify("A"))
        assertEquals(DatabaseContentFingerprint.Change.CHANGED, state.classify("C"))
        state.loaded("C")
        assertEquals(DatabaseContentFingerprint.Change.CHANGED, state.classify("A"))
    }

    @Test fun snapshotsInvalidateEvenIfSameBytesAreLoadedAgain() {
        val state = DatabaseContentFingerprint()
        state.loaded("A")
        val old = state.snapshot()
        state.loaded("A")
        assertNotEquals(old, state.snapshot())
    }

    @Test fun fingerprintIncludesSkippedAndUnreadBytes() {
        val bytes = ByteArray(4096) { it.toByte() }
        val input = FingerprintedDatabaseInput(bytes.inputStream())
        input.read()
        assertEquals(100L, input.skip(100))
        input.read(ByteArray(10))
        input.close()
        assertEquals(fingerprintStream(bytes.inputStream()), input.fingerprint)
    }
}

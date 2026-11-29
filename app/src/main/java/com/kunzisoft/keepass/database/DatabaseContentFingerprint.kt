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

/** Fingerprints are encrypted-file digests, kept only in memory. */
internal class DatabaseContentFingerprint {
    enum class Change { UNKNOWN, SAME, PREVIOUS_LOCAL, CHANGED }
    data class Snapshot(val current: String?, val previousLocal: String?, val generation: Long)
    private var state = Snapshot(null, null, 0L)

    @Synchronized fun snapshot(): Snapshot = state

    @Synchronized fun loaded(hash: String?) {
        state = Snapshot(hash, null, state.generation + 1)
    }

    @Synchronized fun saved(hash: String?) {
        state = Snapshot(hash, state.current, state.generation + 1)
    }

    @Synchronized fun classify(hash: String): Change = when {
        state.current == null -> Change.UNKNOWN
        hash == state.current -> Change.SAME
        hash == state.previousLocal -> Change.PREVIOUS_LOCAL
        else -> Change.CHANGED
    }
}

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

import android.content.ContentResolver
import android.database.ContentObserver
import android.net.Uri
import android.os.Handler
import android.os.Looper

/** One debounced callback per burst of document notifications; no periodic polling. */
internal class DatabaseContentObserver(
    private val resolver: ContentResolver,
    private val uri: Uri,
    private val onChanged: () -> Unit
) {
    private val handler = Handler(Looper.getMainLooper())
    private var registered = false
    private val dispatch = Runnable { if (registered) onChanged() }
    private val observer = object : ContentObserver(handler) {
        override fun onChange(selfChange: Boolean) {
            enqueue()
        }
        override fun onChange(selfChange: Boolean, uri: Uri?) {
            enqueue()
        }
    }

    private fun enqueue() {
        if (!registered) return
        handler.removeCallbacks(dispatch)
        handler.postDelayed(dispatch, 1000L)
    }

    fun start(): Boolean {
        if (registered) return true
        return try {
            resolver.registerContentObserver(uri, false, observer)
            registered = true
            true
        } catch (_: Exception) {
            false
        }
    }

    fun stop() {
        handler.removeCallbacks(dispatch)
        if (registered) {
            registered = false
            runCatching { resolver.unregisterContentObserver(observer) }
        }
    }
}

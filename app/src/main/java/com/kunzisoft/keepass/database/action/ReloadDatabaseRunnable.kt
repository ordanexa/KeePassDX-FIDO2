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

import android.content.Context
import com.kunzisoft.keepass.utils.getUriInputStream
import java.io.File
import java.io.IOException
import com.kunzisoft.keepass.database.ContextualDatabase
import com.kunzisoft.keepass.database.DatabaseContentFingerprint
import com.kunzisoft.keepass.database.exception.UnknownDatabaseLocationException
import com.kunzisoft.keepass.tasks.ActionRunnable
import com.kunzisoft.keepass.tasks.ProgressTaskUpdater
import com.kunzisoft.keepass.utils.AppUtil.getLimits

class ReloadDatabaseRunnable(
    private val context: Context,
    private val mDatabase: ContextualDatabase,
    private val progressTaskUpdater: ProgressTaskUpdater?,
    private val expectedFingerprint: String? = null
) : ActionRunnable() {

    var afterReloadDatabase : ((Result) -> Unit)? = null

    override fun onActionRun() {
        try {
            mDatabase.apply {
                val resolver = context.contentResolver
                // For observer-triggered reloads, verify the exact encrypted candidate before
                // decryption. Never reload a different or stale stream after the probe.
                var snapshot: File? = null
                try {
                    val databaseStream = if (expectedFingerprint != null) {
                        if (!externalReloadState.canPerformClaimedReload())
                            throw IOException("Automatic reload no longer safe")
                        val candidate = File.createTempFile("observer_", ".kdbx", context.cacheDir)
                        snapshot = candidate
                        val input = resolver.getUriInputStream(fileUri)
                            ?: throw UnknownDatabaseLocationException()
                        input.use { source -> candidate.outputStream().use { source.copyTo(it) } }
                        val actual = candidate.inputStream().use { fingerprintStream(it) }
                        if (actual != expectedFingerprint ||
                            contentFingerprint.classify(actual) != DatabaseContentFingerprint.Change.CHANGED)
                            throw IOException("Database changed during reload; retry manually")
                        candidate.inputStream()
                    } else resolver.getFreshDatabaseInputStream(fileUri)
                        ?: throw UnknownDatabaseLocationException()
                    val tracked = if (fileUri?.isGoogleDriveDocument() == true)
                        FingerprintedDatabaseInput(databaseStream) else null
                    reloadData(
                        databaseStream = tracked ?: databaseStream,
                        limits = context.getLimits(),
                        progressTaskUpdater = progressTaskUpdater
                    )
                    contentFingerprint.loaded(tracked?.fingerprint)
                    iconDrawableFactory.clearCache()
                    wasReloaded = true
                    indicateUpToDateData()
                } finally {
                    snapshot?.delete()
                }
            }
        } catch (e: Exception) {
            setError(e)
        }
    }

    override fun onFinishRun() {
        afterReloadDatabase?.invoke(result)
    }
}

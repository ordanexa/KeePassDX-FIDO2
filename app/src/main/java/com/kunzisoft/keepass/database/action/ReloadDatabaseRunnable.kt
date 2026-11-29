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
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.DocumentsContract
import android.util.Log
import android.widget.Toast
import java.security.DigestInputStream
import java.security.MessageDigest
import com.kunzisoft.keepass.database.ContextualDatabase
import com.kunzisoft.keepass.database.exception.UnknownDatabaseLocationException
import com.kunzisoft.keepass.tasks.ActionRunnable
import com.kunzisoft.keepass.tasks.ProgressTaskUpdater
import com.kunzisoft.keepass.utils.AppUtil.getLimits
import com.kunzisoft.keepass.utils.getBinaryDir
import com.kunzisoft.keepass.utils.getUriInputStream

class ReloadDatabaseRunnable(
    private val context: Context,
    private val mDatabase: ContextualDatabase,
    private val progressTaskUpdater: ProgressTaskUpdater?
) : ActionRunnable() {

    private val binaryDir = context.getBinaryDir()
    var afterReloadDatabase : ((Result) -> Unit)? = null

    private var diagnostic: String? = null

    private fun metadata(uri: Uri): String {
        return try {
            val columns = arrayOf(DocumentsContract.Document.COLUMN_LAST_MODIFIED,
                DocumentsContract.Document.COLUMN_SIZE)
            context.contentResolver.query(uri, columns, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    columns.joinToString(" ") { column ->
                        val index = cursor.getColumnIndex(column)
                        val value = if (index >= 0 && !cursor.isNull(index)) cursor.getLong(index) else null
                        "$column=$value"
                    }
                } else "no metadata"
            } ?: "no metadata"
        } catch (e: Exception) {
            "metadata unavailable (${e.javaClass.simpleName})"
        }
    }

    override fun onActionRun() {
        try {
            mDatabase.apply {
                val uri = fileUri
                val isDrive = uri != null && uri.scheme == "content" &&
                    uri.authority == "com.google.android.apps.docs.storage"
                var refresh = "not requested"
                var before = "n/a"
                var after = "n/a"
                if (isDrive && uri != null) {
                    before = metadata(uri)
                    refresh = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        try {
                            context.contentResolver.refresh(uri, null, null).toString()
                        } catch (e: Exception) {
                            "error (${e.javaClass.simpleName})"
                        }
                    } else "unsupported API"
                    after = metadata(uri)
                    Log.i("KdbxReload", "refresh=$refresh before=[$before] after=[$after]")
                }
                val rawStream = context.contentResolver.getUriInputStream(uri)
                    ?: throw UnknownDatabaseLocationException()
                val digest = if (isDrive) MessageDigest.getInstance("SHA-256") else null
                val databaseStream = if (digest != null) DigestInputStream(rawStream, digest) else rawStream
                // Clear before database load
                clearIndexesAndBinaries(binaryDir)
                reloadData(
                    databaseStream = databaseStream,
                    limits = context.getLimits(),
                    progressTaskUpdater = progressTaskUpdater
                )
                // Digest of encrypted bytes actually read by the parser, not a cloud freshness guarantee.
                if (digest != null) {
                    val hash = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    Log.i("KdbxReload", "loaded stream SHA-256=$hash refresh=$refresh metadata=[$after]")
                    diagnostic = "Reload: refresh=$refresh\nSHA-256: ${hash.take(12)}"
                }
                wasReloaded = true
                indicateUpToDateData()
            }
        } catch (e: Exception) {
            setError(e)
        }
    }

    override fun onFinishRun() {
        afterReloadDatabase?.invoke(result)
        diagnostic?.let { message ->
            Handler(Looper.getMainLooper()).post {
                Toast.makeText(context.applicationContext, message, Toast.LENGTH_LONG).show()
            }
        }
    }
}

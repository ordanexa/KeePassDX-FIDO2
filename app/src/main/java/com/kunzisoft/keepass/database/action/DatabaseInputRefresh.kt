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

import android.content.ContentResolver
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import com.kunzisoft.keepass.utils.getUriInputStream
import java.io.InputStream

/**
 * Best-effort Google Drive refresh before opening a database stream.
 * Preserve the metadata/refresh/metadata sequence tested in 0.2.1-alpha.1.
 * This does not guarantee server freshness or protect concurrent writes.
 */
internal fun ContentResolver.getFreshDatabaseInputStream(uri: Uri?): InputStream? {
    if (uri != null && uri.scheme == "content" &&
        uri.authority == "com.google.android.apps.docs.storage" &&
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        val columns = arrayOf(DocumentsContract.Document.COLUMN_LAST_MODIFIED,
            DocumentsContract.Document.COLUMN_SIZE)
        fun probeMetadata() {
            try {
                query(uri, columns, null, null, null)?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        for (column in columns) {
                            val index = cursor.getColumnIndex(column)
                            if (index >= 0 && !cursor.isNull(index)) cursor.getLong(index)
                        }
                    }
                }
            } catch (_: Exception) {
                // Metadata is optional; continue with normal stream handling.
            }
        }
        probeMetadata()
        try {
            refresh(uri, null, null)
        } catch (_: Exception) {
            // Unsupported or offline provider: still attempt normal file access.
        }
        probeMetadata()
    }
    return getUriInputStream(uri)
}

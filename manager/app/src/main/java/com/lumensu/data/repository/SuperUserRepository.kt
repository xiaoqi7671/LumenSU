package com.lumensu.data.repository

import com.lumensu.data.model.AppInfo
import com.lumensu.data.model.AppList

interface SuperUserRepository {
    suspend fun getAppList(force: Boolean = false): Result<AppList>
    suspend fun refreshProfiles(currentApps: List<AppInfo>): Result<List<AppInfo>>
}

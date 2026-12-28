package com.lumensu.ui.viewmodel

import com.lumensu.data.model.AppList
import com.lumensu.data.model.AppInfo
import com.lumensu.data.repository.SuperUserRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test
import java.util.Collections

class SuperUserRefreshTest {
    @Before
    fun setUp() {
        SuperUserViewModel.resetAppListStateForTest()
    }

    @After
    fun tearDown() {
        SuperUserViewModel.resetAppListStateForTest()
    }

    @Test(timeout = 5000)
    fun manualRefreshWaitsForOlderScanAndCoalescesConsecutiveRequests() = runBlocking {
        val cached = AppList(emptyList(), emptyList(), listOf(0))
        val updated = AppList(emptyList(), emptyList(), listOf(1))
        val started = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val requests = Collections.synchronizedList(mutableListOf<Boolean>())
        val repo = object : SuperUserRepository {
            override suspend fun getAppList(force: Boolean): Result<AppList> {
                requests += force
                if (!force) {
                    started.complete(Unit)
                    release.await()
                    return Result.success(cached)
                }
                return Result.success(updated)
            }

            override suspend fun refreshProfiles(currentApps: List<AppInfo>) = error("Unexpected profile refresh")
        }

        val initial = async { SuperUserViewModel.loadApps(useCache = false, repo = repo) }
        started.await()
        val ordinary = async(start = CoroutineStart.UNDISPATCHED) {
            SuperUserViewModel.loadApps(useCache = false, repo = repo)
        }
        val manual1 = async(start = CoroutineStart.UNDISPATCHED) {
            SuperUserViewModel.loadApps(useCache = false, repo = repo, force = true)
        }
        val manual2 = async(start = CoroutineStart.UNDISPATCHED) {
            SuperUserViewModel.loadApps(useCache = false, repo = repo, force = true)
        }
        assertEquals(listOf(false), requests.toList())

        release.complete(Unit)

        assertSame(cached, initial.await().getOrThrow())
        assertSame(cached, ordinary.await().getOrThrow())
        assertSame(updated, manual1.await().getOrThrow())
        assertSame(updated, manual2.await().getOrThrow())
        assertEquals(listOf(false, true), requests.toList())
        assertSame(updated, SuperUserViewModel.loadApps(useCache = true, repo = repo).getOrThrow())
        assertEquals(listOf(false, true), requests.toList())
    }
}
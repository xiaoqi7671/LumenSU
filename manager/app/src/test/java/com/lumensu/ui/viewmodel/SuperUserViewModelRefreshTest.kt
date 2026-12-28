package com.lumensu.ui.viewmodel

import com.lumensu.data.model.AppList
import com.lumensu.data.model.AppInfo
import com.lumensu.data.repository.SettingsRepository
import com.lumensu.data.repository.SuperUserRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.lang.reflect.Proxy
import java.util.Collections

@OptIn(ExperimentalCoroutinesApi::class)
class SuperUserViewModelRefreshTest {
    @Before
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        SuperUserViewModel.resetAppListStateForTest()
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        SuperUserViewModel.resetAppListStateForTest()
    }

    private fun viewModel(repo: SuperUserRepository): SuperUserViewModel {
        val settings = Proxy.newProxyInstance(
            SettingsRepository::class.java.classLoader,
            arrayOf(SettingsRepository::class.java),
        ) { _, method, _ ->
            when (method.returnType) {
                java.lang.Boolean.TYPE -> false
                java.lang.Integer.TYPE -> 0
                java.lang.Long.TYPE -> 0L
                java.lang.Float.TYPE -> 0f
                java.lang.Double.TYPE -> 0.0
                else -> null
            }
        } as SettingsRepository
        return SuperUserViewModel(repo, settings)
    }

    @Test(timeout = 5000)
    fun publicLoadAppListForceWaitsForOldScanAndPublishesFinalUiList() = runBlocking {
        val oldResult = AppList(emptyList(), emptyList(), listOf(1))
        val forcedResult = AppList(emptyList(), emptyList(), listOf(2))
        val started = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val requests = Collections.synchronizedList(mutableListOf<Boolean>())
        val repo = object : SuperUserRepository {
            override suspend fun getAppList(force: Boolean): Result<AppList> {
                requests += force
                if (!force) {
                    started.complete(Unit)
                    release.await()
                    return Result.success(oldResult)
                }
                return Result.success(forcedResult)
            }

            override suspend fun refreshProfiles(currentApps: List<AppInfo>) = error("Unexpected profile refresh")
        }

        val vm = viewModel(repo)
        val oldJob = vm.loadAppList(force = false)
        started.await()

        val forcedJob = vm.loadAppList(force = true)
        assertEquals(listOf(false), requests.toList())
        assertTrue(forcedJob.isActive)

        release.complete(Unit)
        oldJob.join()
        forcedJob.join()

        // The old scan completes first, then exactly one forced scan runs.
        assertEquals(listOf(false, true), requests.toList())
        assertEquals(listOf(2), vm.uiState.value.userIds)
        assertFalse(vm.uiState.value.isRefreshing)
        assertTrue(vm.uiState.value.hasLoaded)
    }

    @Test(timeout = 5000)
    fun consecutivePublicForceRefreshesShareOneActiveScan() = runBlocking {
        val forcedResult = AppList(emptyList(), emptyList(), listOf(7))
        val started = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val requests = Collections.synchronizedList(mutableListOf<Boolean>())
        val repo = object : SuperUserRepository {
            override suspend fun getAppList(force: Boolean): Result<AppList> {
                requests += force
                started.complete(Unit)
                release.await()
                return Result.success(forcedResult)
            }

            override suspend fun refreshProfiles(currentApps: List<AppInfo>) = error("Unexpected profile refresh")
        }

        val vm = viewModel(repo)
        val first = vm.loadAppList(force = true)
        started.await()
        val second = vm.loadAppList(force = true)
        val third = vm.loadAppList(force = true)

        assertSame(first, second)
        assertSame(first, third)
        assertEquals(listOf(true), requests.toList())

        release.complete(Unit)
        first.join()
        assertEquals(listOf(true), requests.toList())
        assertEquals(listOf(7), vm.uiState.value.userIds)
        assertFalse(vm.uiState.value.isRefreshing)
        assertTrue(vm.uiState.value.hasLoaded)
    }

    @Test(timeout = 5000)
    fun forcedRefreshFailureClearsRefreshingAndReportsError() = runBlocking {
        val failure = IllegalStateException("forced scan failed")
        val requests = Collections.synchronizedList(mutableListOf<Boolean>())
        val repo = object : SuperUserRepository {
            override suspend fun getAppList(force: Boolean): Result<AppList> {
                requests += force
                return Result.failure(failure)
            }

            override suspend fun refreshProfiles(currentApps: List<AppInfo>) = error("Unexpected profile refresh")
        }

        val vm = viewModel(repo)
        vm.loadAppList(force = true).join()

        assertEquals(listOf(true), requests.toList())
        assertFalse(vm.uiState.value.isRefreshing)
        assertTrue(vm.uiState.value.hasLoaded)
        assertNotNull(vm.uiState.value.error)
        assertEquals("forced scan failed", vm.uiState.value.error?.message)
        assertTrue(vm.uiState.value.userIds.isEmpty())
    }
}
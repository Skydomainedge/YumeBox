/*
 * This file is part of YumeBox.
 *
 * YumeBox is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c)  YumeYucca 2025 - Present
 *
 */

package com.github.yumeyucca.yumebox.runtime.service.session

import android.content.Context
import android.content.pm.LauncherApps
import android.content.pm.PackageManager
import com.github.yumeyucca.yumebox.core.model.EbpfConfig
import com.github.yumeyucca.yumebox.core.model.EbpfDnsMode
import com.github.yumeyucca.yumebox.core.model.RunMode
import com.github.yumeyucca.yumebox.core.model.TunConfig
import com.github.yumeyucca.yumebox.core.util.ANDROID_PER_USER_UID_RANGE
import com.github.yumeyucca.yumebox.core.util.parseUserPackageSpec
import com.github.yumeyucca.yumebox.data.model.AccessControlMode
import com.github.yumeyucca.yumebox.data.store.NetworkSettingsStore
import com.github.yumeyucca.yumebox.runtime.api.appContextOrSelf
import com.github.yumeyucca.yumebox.runtime.api.currentAndroidUserId
import com.github.yumeyucca.yumebox.runtime.api.userHandleForUserId
import com.github.yumeyucca.yumebox.runtime.service.config.ServiceStore
import com.github.yumeyucca.yumebox.runtime.service.profile.Imported
import com.github.yumeyucca.yumebox.runtime.service.profile.ImportedDao
import com.github.yumeyucca.yumebox.runtime.service.root.RootPackageShell
import com.github.yumeyucca.yumebox.runtime.service.util.importedDir
import java.io.File
import java.nio.file.Files
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class SessionRuntimeSpecFactory(
    context: Context,
    private val store: ServiceStore,
    private val networkSettings: NetworkSettingsStore,
    private val importedDao: ImportedDao,
    private val rootPackageShell: RootPackageShell,
) {
    private val context: Context = context.appContextOrSelf
    private val compiledConfigPipeline = CompiledConfigPipeline(this.context)

    fun createActiveSpec(mode: RunMode = networkSettings.runMode.value): RuntimeSpec =
        createSpec(requireActiveProfile(), mode = mode)

    /** Inspect the same document as launch, without touching the live scripts' logs. */
    internal suspend fun compileForDisplay(uuid: UUID): ProfileRuntimeConfig =
        withContext(Dispatchers.IO) {
            val profile = importedDao.queryByUUID(uuid) ?: error("Profile not found: $uuid")
            val scratchDir = Files.createTempDirectory(context.cacheDir.toPath(), "runtime-config-").toFile()
            try {
                val spec = createSpec(profile, mode = networkSettings.runMode.value, scratchDir = scratchDir)
                ProfileRuntimeConfig(spec.profileUuid, compiledConfigPipeline.compile(spec).finalYaml, isPreview = true)
            } finally {
                scratchDir.deleteRecursively()
            }
        }

    private fun createSpec(
        profile: Imported,
        mode: RunMode = networkSettings.runMode.value,
        scratchDir: File? = null,
    ): RuntimeSpec {
        val passthrough = networkSettings.disableAllOverride.value
        val profileDir = context.importedDir.resolve(profile.uuid.toString())
        val userOverrides =
            if (passthrough) emptyList()
            else compiledConfigPipeline.resolveOverrideSpecs(profile.uuid.toString(), scratchDir)
        val builtInEbpf =
            if (mode == RunMode.Ebpf && !passthrough) {
                listOf(
                    EbpfOverride.materialize(
                        config = buildEbpfConfig(),
                        outputDir = scratchDir ?: profileDir,
                        providerRootDir = profileDir,
                    )
                )
            } else {
                if (scratchDir == null) {
                    profileDir.resolve(EbpfOverride.FILE_NAME).delete()
                }
                emptyList()
            }
        return RuntimeSpec(
            profileUuid = profile.uuid.toString(),
            profileName = profile.name,
            profileDir = profileDir.absolutePath,
            ageSecretKey = profile.ageSecretKey?.trim()?.takeIf { it.isNotEmpty() },
            // Built-in eBPF listener goes first so user overrides targeting `ebpf-in` win cleanly once deduplicated.
            overrideSpecs = builtInEbpf + userOverrides,
            passthrough = passthrough,
        )
    }

    private fun buildEbpfConfig(): EbpfConfig {
        val access = resolveTunAccessControl()
        val dnsMode = networkSettings.ebpfDnsMode.value
        // Under ALLOW_SPECIFIC (whitelist) + respect_policy, Android's system DNS resolver `netd` (UID 0) would be
        // bypassed unless explicitly included, leaking libc getaddrinfo() queries for whitelisted apps to carrier DNS.
        // Keep UID 0 included when at least one non-self app is selected, while UID 1052 (dnsmasq tethering) and
        // UID 2000 (adbd/shell) remain isolated. Empty selection keeps only self UID pinned (fail-closed).
        val includeUid =
            if (
                networkSettings.accessControlMode.value == AccessControlMode.ALLOW_SPECIFIC &&
                    dnsMode == EbpfDnsMode.RespectPolicy &&
                    access.includeUid.any { it != context.applicationInfo.uid }
            ) {
                (listOf(EbpfConfig.UID_NETD_ROOT) + access.includeUid).distinct().sorted()
            } else {
                access.includeUid
            }
        return EbpfConfig(
            enableShared = networkSettings.ebpfEnableShared.value,
            sharedInterfaces = networkSettings.ebpfSharedInterfaces.value,
            sharedExcludeSourceCidr = networkSettings.ebpfSharedExcludeSourceCidr.value,
            sharedExcludeMacAddress = networkSettings.ebpfSharedExcludeMacAddress.value,
            dnsMode = dnsMode,
            enableIpv6 = networkSettings.ebpfEnableIpv6.value,
            bypassPrivateAddress = networkSettings.ebpfBypassPrivateAddress.value,
            bypassCn = networkSettings.ebpfBypassCn.value,
            isolateTetheringDns = networkSettings.ebpfIsolateTetheringDns.value,
            isolateAdb = networkSettings.ebpfIsolateAdb.value,
            includeUid = includeUid,
            excludeUid = access.excludeUid,
            includeAndroidUser = access.includeAndroidUser,
        )
    }

    internal fun managedTunConfig(): TunConfig {
        val access = resolveTunAccessControl()
        return TunConfig(
            ifName = networkSettings.tunIfName.value,
            mtu = networkSettings.tunMtu.value,
            stack = networkSettings.tunStack.value.toCoreStack(),
            autoRoute = networkSettings.tunAutoRoute.value,
            strictRoute = networkSettings.tunStrictRoute.value,
            autoRedirect = networkSettings.tunAutoRedirect.value,
            includeUid = access.includeUid,
            excludeUid = access.excludeUid,
            includeAndroidUser = access.includeAndroidUser,
            routeExcludeAddress = networkSettings.tunRouteExcludeAddress.value,
            inet6Address = if (networkSettings.enableIPv6.value) listOf("fdfe:dcba:9876::1/126") else emptyList(),
        )
    }

    /**
     * Maps the shared access-control setting onto Tun uid rules. The cmfa build stubs out mihomo's
     * include/exclude-package, so a selected PACKAGE must be resolved to a UID here (include-uid / exclude-uid).
     * All-apps modes fall back to include-android-user (+ the built-in system-uid exclusion in [TunConfig]).
     */
    private fun resolveTunAccessControl(): TunAccessControl {
        val self = context.applicationInfo.uid
        val includeAndroidUser = resolveIncludeAndroidUsers()
        return when (networkSettings.accessControlMode.value) {
            AccessControlMode.ALLOW_ALL -> {
                TunAccessControl(includeAndroidUser = includeAndroidUser)
            }

            AccessControlMode.ALLOW_SPECIFIC -> {
                TunAccessControl(includeUid = (resolveSelectedUids(self) + self).sorted())
            }

            AccessControlMode.DENY_SPECIFIC -> {
                TunAccessControl(excludeUid = resolveSelectedUids(self), includeAndroidUser = includeAndroidUser)
            }
        }
    }

    private fun resolveSelectedUids(excludeUid: Int): List<Int> {
        val selectedPackages =
            networkSettings.accessControlPackages.value
                .mapNotNull { parseUserPackageSpec(it, currentAndroidUserId())?.key }
                .toSet()
        if (selectedPackages.isEmpty()) return emptyList()
        val rootUidMap = rootPackageShell.queryPackageUidMap(selectedPackages)
        return selectedPackages
            .mapNotNull { pkgKey -> rootUidMap?.get(pkgKey) ?: resolvePackageUid(pkgKey) }
            .filter { it != excludeUid }
            .distinct()
            .sorted()
    }

    /**
     * Empty list means "all Android users": sing-tun does not install per-user ExcludeUID ranges. The old hard-coded
     * default [0, 10] only kept owner + work-profile traffic and silently dropped every other multi-user profile.
     */
    private fun resolveIncludeAndroidUsers(): List<Int> {
        val users = networkSettings.tunIncludeAndroidUser.value
        if (users == LEGACY_INCLUDE_ANDROID_USERS) {
            networkSettings.tunIncludeAndroidUser.set(emptyList())
            return emptyList()
        }
        return users
    }

    private fun resolvePackageUid(pkgKey: String): Int? {
        val spec = parseUserPackageSpec(pkgKey, currentAndroidUserId()) ?: return null
        if (spec.userId == currentAndroidUserId()) {
            return runCatching {
                context.packageManager.getPackageInfo(spec.packageName, 0).applicationInfo?.uid
            }
                .getOrNull()
        }
        val userHandle = userHandleForUserId(spec.userId)
        val profileUid = runCatching {
            context.getSystemService(LauncherApps::class.java)?.getApplicationInfo(spec.packageName, 0, userHandle)?.uid
        }
            .getOrNull()
        if (profileUid != null) return profileUid

        val baseUid =
            runCatching {
                context.packageManager
                    .getApplicationInfo(
                        spec.packageName,
                        PackageManager.ApplicationInfoFlags.of(PackageManager.MATCH_UNINSTALLED_PACKAGES.toLong()),
                    )
                    .uid
            }
                .getOrNull() ?: return null
        return spec.userId * ANDROID_PER_USER_UID_RANGE + (baseUid % ANDROID_PER_USER_UID_RANGE)
    }

    private data class TunAccessControl(
        val includeUid: List<Int> = emptyList(),
        val excludeUid: List<Int> = emptyList(),
        val includeAndroidUser: List<Int> = emptyList(),
    )

    private companion object {
        private val LEGACY_INCLUDE_ANDROID_USERS = listOf(0, 10)
    }

    private fun requireActiveProfile(): Imported {
        val profileId = store.activeProfile ?: error("No active profile selected")
        return importedDao.queryByUUID(profileId) ?: error("Active profile metadata not found: $profileId")
    }
}

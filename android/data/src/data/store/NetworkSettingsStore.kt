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

package com.github.yumeyucca.yumebox.data.store

import com.github.yumeyucca.yumebox.core.model.ControlChannel
import com.github.yumeyucca.yumebox.core.model.EbpfDnsMode
import com.github.yumeyucca.yumebox.core.model.RunMode
import com.github.yumeyucca.yumebox.core.model.TunConfig
import com.github.yumeyucca.yumebox.data.model.AccessControlImportStrategy
import com.github.yumeyucca.yumebox.data.model.AccessControlMode
import com.github.yumeyucca.yumebox.data.model.AccessControlSortMode
import com.github.yumeyucca.yumebox.data.model.TunStack
import com.github.yumeyucca.yumebox.data.model.WifiAutomationFallbackAction
import com.github.yumeyucca.yumebox.data.model.WifiAutomationRule
import com.tencent.mmkv.MMKV
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString

/** The Tun knobs the network-settings screens render as one group. */
data class TunOptionsSnapshot(
    val ifName: String = TunConfig.DefaultIfName,
    val mtu: Int = TunConfig.DefaultMtu,
    val stack: TunStack = TunStack.Mips,
    val autoRoute: Boolean = true,
    val strictRoute: Boolean = false,
    val autoRedirect: Boolean = true,
    val managedTun: Boolean = false,
    val enableIPv6: Boolean = false,
)

/** The native eBPF knobs rendered as one group. Defaults isolate tethering DNS (1052) and ADB (2000). */
data class EbpfOptionsSnapshot(
    val bypassCn: Boolean = true,
    val isolateTetheringDns: Boolean = true,
    val isolateAdb: Boolean = true,
    val bypassPrivateAddress: Boolean = true,
    val enableIpv6: Boolean = true,
    val dnsMode: EbpfDnsMode = EbpfDnsMode.RespectPolicy,
    val enableShared: Boolean = false,
    val sharedInterfaces: List<String> = emptyList(),
    val sharedExcludeSourceCidr: List<String> = emptyList(),
    val sharedExcludeMacAddress: List<String> = emptyList(),
)

/** Every network/Tun/eBPF setting the settings screens need, emitted as one value. */
data class NetworkSettingsSnapshot(
    val runMode: RunMode = RunMode.VpnService,
    val bypassPrivateNetwork: Boolean = true,
    val dnsHijack: Boolean = false,
    val allowBypass: Boolean = true,
    val enableIPv6: Boolean = false,
    val systemProxy: Boolean = true,
    val disableAllOverride: Boolean = false,
    val controlChannel: ControlChannel = ControlChannel.IpcFirst,
    val accessControlMode: AccessControlMode = AccessControlMode.ALLOW_ALL,
    val tun: TunOptionsSnapshot = TunOptionsSnapshot(),
    val ebpf: EbpfOptionsSnapshot = EbpfOptionsSnapshot(),
)

class NetworkSettingsStore(externalMmkv: MMKV) : MMKVPreference(externalMmkv = externalMmkv) {
    companion object {
        const val MMKV_ID = "network_settings"
    }

    val runMode by enumFlow(RunMode.VpnService)

    val bypassPrivateNetwork by boolFlow(true)
    // The old true default was not persisted; keep only choices actually written to MMKV.
    val dnsHijack by boolFlow(false)
    val allowBypass by boolFlow(true)
    val enableIPv6 by boolFlow(false)
    val systemProxy by boolFlow(true)

    val disableAllOverride by boolFlow(false)
    val controlChannel by enumFlow(ControlChannel.IpcFirst)

    val managedTun by boolFlow(false)

    val tunStack by enumFlow(TunStack.Mips)
    val tunRouteExcludeAddress by stringListFlow(emptyList())
    val tunIfName by strFlow(TunConfig.DefaultIfName)
    val tunMtu by intFlow(TunConfig.DefaultMtu)
    val tunAutoRoute by boolFlow(true)

    val tunStrictRoute by boolFlow(false)
    val tunAutoRedirect by boolFlow(true)

    val tunIncludeAndroidUser by intListFlow(emptyList())

    // Native eBPF options — safe Android defaults isolate tethering dnsmasq (UID 1052) and ADB/shell (UID 2000)
    // under `respect_policy` and keep shared TC off unless explicitly enabled.
    val ebpfBypassCn by boolFlow(true)
    val ebpfIsolateTetheringDns by boolFlow(true)
    val ebpfIsolateAdb by boolFlow(true)
    val ebpfBypassPrivateAddress by boolFlow(true)
    val ebpfEnableIpv6 by boolFlow(true)
    val ebpfDnsMode by enumFlow(EbpfDnsMode.RespectPolicy)
    val ebpfEnableShared by boolFlow(false)
    val ebpfSharedInterfaces by stringListFlow(emptyList())
    val ebpfSharedExcludeSourceCidr by stringListFlow(emptyList())
    val ebpfSharedExcludeMacAddress by stringListFlow(emptyList())

    val accessControlMode by enumFlow(AccessControlMode.ALLOW_ALL)
    val accessControlPackages by stringSetFlow(emptySet())
    val accessControlSelectedFirst by boolFlow(true)
    val accessControlShowSystemApps by boolFlow(false)
    val accessControlSortMode by enumFlow(AccessControlSortMode.LABEL)
    val accessControlImportStrategy by enumFlow(AccessControlImportStrategy.MERGE)

    val wifiAutomationEnabled by boolFlow(false)
    val wifiAutomationLocationRequested by boolFlow(false)
    val wifiAutomationRules: Preference<List<WifiAutomationRule>> by
        jsonListFlow(
            default = emptyList(),
            decode = { source -> decodeFromString<List<WifiAutomationRule>>(source) },
            encode = { rules -> encodeToString(rules) },
        )

    val wifiAutomationOtherWifiAction by enumFlow(WifiAutomationFallbackAction.Keep)
    val wifiAutomationNoWifiAction by enumFlow(WifiAutomationFallbackAction.Keep)

    val wifiAutomationOtherWifiProfileUuid by strFlow("")
    val wifiAutomationNoWifiProfileUuid by strFlow("")

    /** The current snapshot, for state holders that need a synchronous initial value. */
    fun initialSnapshot(): NetworkSettingsSnapshot =
        NetworkSettingsSnapshot(
            runMode = runMode.value,
            bypassPrivateNetwork = bypassPrivateNetwork.value,
            dnsHijack = dnsHijack.value,
            allowBypass = allowBypass.value,
            enableIPv6 = enableIPv6.value,
            systemProxy = systemProxy.value,
            disableAllOverride = disableAllOverride.value,
            controlChannel = controlChannel.value,
            accessControlMode = accessControlMode.value,
            tun =
                TunOptionsSnapshot(
                    ifName = tunIfName.value,
                    mtu = tunMtu.value,
                    stack = tunStack.value,
                    autoRoute = tunAutoRoute.value,
                    strictRoute = tunStrictRoute.value,
                    autoRedirect = tunAutoRedirect.value,
                    managedTun = managedTun.value,
                    enableIPv6 = enableIPv6.value,
                ),
            ebpf =
                EbpfOptionsSnapshot(
                    bypassCn = ebpfBypassCn.value,
                    isolateTetheringDns = ebpfIsolateTetheringDns.value,
                    isolateAdb = ebpfIsolateAdb.value,
                    bypassPrivateAddress = ebpfBypassPrivateAddress.value,
                    enableIpv6 = ebpfEnableIpv6.value,
                    dnsMode = ebpfDnsMode.value,
                    enableShared = ebpfEnableShared.value,
                    sharedInterfaces = ebpfSharedInterfaces.value,
                    sharedExcludeSourceCidr = ebpfSharedExcludeSourceCidr.value,
                    sharedExcludeMacAddress = ebpfSharedExcludeMacAddress.value,
                ),
        )

    /**
     * One reactive view over every network/Tun/eBPF setting. The screens aggregate this instead of nesting `combine`
     * calls over individual preferences, so adding a setting cannot silently leave a screen one field behind.
     */
    fun snapshotFlow(): Flow<NetworkSettingsSnapshot> =
        combine(
            combine(
                runMode.state,
                bypassPrivateNetwork.state,
                dnsHijack.state,
                allowBypass.state,
                enableIPv6.state,
            ) { mode, bypassPrivate, dns, allow, ipv6 ->
                BaseSnapshot(mode, bypassPrivate, dns, allow, ipv6)
            },
            combine(systemProxy.state, disableAllOverride.state, controlChannel.state, accessControlMode.state) {
                proxy,
                disableAll,
                channel,
                access ->
                ProxySnapshot(proxy, disableAll, channel, access)
            },
            combine(
                tunIfName.state,
                tunMtu.state,
                tunStack.state,
                tunAutoRoute.state,
                tunStrictRoute.state,
            ) { ifName, mtu, stack, autoRoute, strictRoute ->
                TunSnapshot(ifName, mtu, stack, autoRoute, strictRoute)
            },
            combine(tunAutoRedirect.state, managedTun.state) { autoRedirect, managed ->
                TunExtra(autoRedirect, managed)
            },
            combine(
                combine(
                    ebpfBypassCn.state,
                    ebpfIsolateTetheringDns.state,
                    ebpfIsolateAdb.state,
                    ebpfBypassPrivateAddress.state,
                    ebpfEnableIpv6.state,
                ) { bypassCn, isolateTetheringDns, isolateAdb, bypassPrivateAddress, enableIpv6 ->
                    EbpfCoreSnapshot(bypassCn, isolateTetheringDns, isolateAdb, bypassPrivateAddress, enableIpv6)
                },
                combine(
                    ebpfDnsMode.state,
                    ebpfEnableShared.state,
                    ebpfSharedInterfaces.state,
                    ebpfSharedExcludeSourceCidr.state,
                    ebpfSharedExcludeMacAddress.state,
                ) { dnsMode, enableShared, sharedInterfaces, excludeCidr, excludeMac ->
                    EbpfSharedSnapshot(dnsMode, enableShared, sharedInterfaces, excludeCidr, excludeMac)
                },
            ) { core, shared ->
                EbpfOptionsSnapshot(
                    bypassCn = core.bypassCn,
                    isolateTetheringDns = core.isolateTetheringDns,
                    isolateAdb = core.isolateAdb,
                    bypassPrivateAddress = core.bypassPrivateAddress,
                    enableIpv6 = core.enableIpv6,
                    dnsMode = shared.dnsMode,
                    enableShared = shared.enableShared,
                    sharedInterfaces = shared.sharedInterfaces,
                    sharedExcludeSourceCidr = shared.sharedExcludeSourceCidr,
                    sharedExcludeMacAddress = shared.sharedExcludeMacAddress,
                )
            },
        ) { base, proxy, tun, extra, ebpf ->
            NetworkSettingsSnapshot(
                runMode = base.runMode,
                bypassPrivateNetwork = base.bypassPrivateNetwork,
                dnsHijack = base.dnsHijack,
                allowBypass = base.allowBypass,
                enableIPv6 = base.enableIPv6,
                systemProxy = proxy.systemProxy,
                disableAllOverride = proxy.disableAllOverride,
                controlChannel = proxy.controlChannel,
                accessControlMode = proxy.accessControlMode,
                tun =
                    TunOptionsSnapshot(
                        ifName = tun.ifName,
                        mtu = tun.mtu,
                        stack = tun.stack,
                        autoRoute = tun.autoRoute,
                        strictRoute = tun.strictRoute,
                        autoRedirect = extra.autoRedirect,
                        managedTun = extra.managedTun,
                        enableIPv6 = base.enableIPv6,
                    ),
                ebpf = ebpf,
            )
        }

    private data class BaseSnapshot(
        val runMode: RunMode,
        val bypassPrivateNetwork: Boolean,
        val dnsHijack: Boolean,
        val allowBypass: Boolean,
        val enableIPv6: Boolean,
    )

    private data class ProxySnapshot(
        val systemProxy: Boolean,
        val disableAllOverride: Boolean,
        val controlChannel: ControlChannel,
        val accessControlMode: AccessControlMode,
    )

    private data class TunSnapshot(
        val ifName: String,
        val mtu: Int,
        val stack: TunStack,
        val autoRoute: Boolean,
        val strictRoute: Boolean,
    )

    private data class TunExtra(
        val autoRedirect: Boolean,
        val managedTun: Boolean,
    )

    private data class EbpfCoreSnapshot(
        val bypassCn: Boolean,
        val isolateTetheringDns: Boolean,
        val isolateAdb: Boolean,
        val bypassPrivateAddress: Boolean,
        val enableIpv6: Boolean,
    )

    private data class EbpfSharedSnapshot(
        val dnsMode: EbpfDnsMode,
        val enableShared: Boolean,
        val sharedInterfaces: List<String>,
        val sharedExcludeSourceCidr: List<String>,
        val sharedExcludeMacAddress: List<String>,
    )
}

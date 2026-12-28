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

import com.github.yumeyucca.yumebox.core.model.EbpfConfig
import com.github.yumeyucca.yumebox.core.model.OverrideSpec
import com.github.yumeyucca.yumebox.core.util.YamlCodec
import java.io.File

/**
 * Builds the built-in native eBPF listener (`ebpf-in`) and optional CN-IP bypass rule provider from [EbpfConfig].
 *
 * Key compatibility contracts with `mihomo-ebpf` (`cmfa` + `with_ebpf`):
 * - Uses `mode: local` by default (never hardcodes a non-existent Linux `br0` shared bridge on Android).
 * - Emits `local.dns-mode` (default `respect_policy`) instead of legacy top-level `dns-mode: hijack` so
 *   `local.exclude-uid` actually governs port-53 queries in `cgroup.bpf.c`.
 * - Excludes Android tethering `dnsmasq` (`UID 1052`) and `shell`/`adbd` (`UID 2000`) by default to prevent Fake-IP
 *   (`198.18.0.0/15`, `2001:2::/48`) leakage onto USB/Wi-Fi tethering clients.
 * - Uses numeric `include-uid` / `exclude-uid` / `include-android-user` (never `include-package` or `exclude-package`,
 *   which are stubbed out in `cmfa` mihomo builds).
 * - Always emits the `ebpf-in` listener even when `bypassCn == false`; turning CN bypass off only omits
 *   `bypass-rule-set` and the `CN-IP` rule provider.
 * - Emits `shared:` ONLY when `enableShared == true` (`mode: hybrid`), because `mihomo-ebpf`'s `validateSharedOptions`
 *   rejects any `shared.*` keys when `mode: local`.
 * - Merges `tun.enable: false` (`tun-merge`) so unified profiles carrying `tun.enable: true` do not fail
 *   `RootRuntime.validateRootMode` or mihomo's `validateTrafficMode` when launched in `RunMode.Ebpf`.
 */
object EbpfOverride {
    const val FILE_NAME = "__ebpf_cn_override__.yaml"
    private const val LISTENER_NAME = "ebpf-in"
    private const val CN_PROVIDER_NAME = "CN-IP"
    private const val CN_PROVIDER_URL = "https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geoip/cn.mrs"
    private const val CN_PROVIDER_RELATIVE_PATH = "./providers/rules/cn-ip.mrs"

    fun buildYaml(config: EbpfConfig, providerPath: String = CN_PROVIDER_RELATIVE_PATH): String {
        val local =
            linkedMapOf<String, Any?>(
                "dns-mode" to config.dnsMode.coreValue,
                "ipv6" to config.enableIpv6,
                "bypass-private-address" to config.bypassPrivateAddress,
            )

        val excludeUids =
            buildList {
                    if (config.isolateTetheringDns) {
                        add(EbpfConfig.UID_DNS_TETHER)
                    }
                    if (config.isolateAdb) {
                        add(EbpfConfig.UID_SHELL_ADB)
                    }
                    addAll(config.excludeUid)
                }
                .filter { it >= 0 }
                .distinct()
                .sorted()
        val rawIncludeUids = config.includeUid.filter { it >= 0 }.distinct().sorted()
        val excludeUidSet = excludeUids.toSet()
        // Strip explicitly isolated UIDs (e.g. UID 2000 if com.android.shell was selected) from include-uid while
        // preserving a non-empty whitelist so default-bypass never fails open.
        val includeUids = rawIncludeUids.filterNot { it in excludeUidSet }.ifEmpty { rawIncludeUids }
        val includeAndroidUsers = config.includeAndroidUser.filter { it >= 0 }.distinct().sorted()

        if (includeUids.isNotEmpty()) {
            local["include-uid"] = includeUids
        }
        if (excludeUids.isNotEmpty()) {
            local["exclude-uid"] = excludeUids
        }
        if (includeAndroidUsers.isNotEmpty()) {
            local["include-android-user"] = includeAndroidUsers
        }

        val listener =
            linkedMapOf<String, Any?>(
                "name" to LISTENER_NAME,
                "type" to "ebpf",
                "mode" to if (config.enableShared) "hybrid" else "local",
            )

        if (config.bypassCn) {
            listener["bypass-rule-set"] = listOf(CN_PROVIDER_NAME)
        }

        listener["local"] = local

        if (config.enableShared) {
            val interfaces =
                config.sharedInterfaces
                    .map(String::trim)
                    .filter { it.isNotEmpty() && !it.equals("lo", ignoreCase = true) }
                    .distinct()
                    .ifEmpty { EbpfConfig.DefaultAndroidTetherInterfaces }
            val shared =
                linkedMapOf<String, Any?>(
                    "interface" to interfaces,
                    "dns-mode" to config.dnsMode.coreValue,
                    "ipv6" to config.enableIpv6,
                    "bypass-private-address" to config.bypassPrivateAddress,
                )
            val excludeSourceCidrs =
                config.sharedExcludeSourceCidr.mapNotNull(EbpfConfig::normalizeCidrOrNull).distinct()
            if (excludeSourceCidrs.isNotEmpty()) {
                shared["exclude-source-cidr"] = excludeSourceCidrs
            }
            val excludeMacs = config.sharedExcludeMacAddress.mapNotNull(EbpfConfig::normalizeMacOrNull).distinct()
            if (excludeMacs.isNotEmpty()) {
                shared["exclude-mac-address"] = excludeMacs
            }
            listener["shared"] = shared
        }

        val override =
            linkedMapOf<String, Any?>(
                "tun-merge" to linkedMapOf<String, Any?>("enable" to false),
                "listeners+" to listOf(listener),
            )

        if (config.bypassCn) {
            override["rule-providers-merge"] =
                linkedMapOf(
                    CN_PROVIDER_NAME to
                        linkedMapOf<String, Any?>(
                            "type" to "http",
                            "behavior" to "ipcidr",
                            "format" to "mrs",
                            "interval" to 86400,
                            "path" to providerPath,
                            "url" to CN_PROVIDER_URL,
                        )
                )
        }

        return YamlCodec.dumpMap(override)
    }

    fun materialize(config: EbpfConfig, outputDir: File, providerRootDir: File = outputDir): OverrideSpec {
        outputDir.mkdirs()
        val file = File(outputDir, FILE_NAME)
        val providerFile = File(providerRootDir, "providers/rules/cn-ip.mrs")
        if (config.bypassCn) {
            providerFile.parentFile?.mkdirs()
        }
        file.writeText(buildYaml(config, CN_PROVIDER_RELATIVE_PATH))
        return OverrideSpec(path = file.absolutePath, ext = "yaml")
    }
}

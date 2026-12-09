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

package com.github.yumeyucca.yumebox.core.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Policy for the root native eBPF run mode (`type: ebpf` listener in mihomo-ebpf).
 *
 * Android-safe defaults keep interception strictly on the local cgroup v2 data plane (`mode: local`),
 * use `local.dns-mode: respect_policy`, and exclude Android's tethering DNS daemon (`UID 1052`,
 * `dns_tether` / `dnsmasq`) plus ADB/shell (`UID 2000`, `shell`).
 *
 * Why `respect_policy` is required alongside `exclude-uid`: in `mihomo-ebpf`'s `cgroup.bpf.c`,
 * `dns-mode: hijack` sets `force_dns` and bypasses `uid_bypassed(config)` on port 53. Using
 * `hijack` therefore leaks Fake-IP responses from `dnsmasq` (UID 1052) to USB/Wi-Fi tether clients,
 * which cannot reach phone-local Fake-IP ranges (`198.18.0.0/15`, `2001:2::/48`) and blackhole on
 * the upstream cellular/Wi-Fi interface. With `respect_policy`, excluded UIDs bypass port-53
 * interception completely while non-excluded local callers (notably `netd` UID 0 and user apps)
 * still have port 53 intercepted ahead of `bypass-private-address` and `bypass-rule-set`.
 */
@Serializable
data class EbpfConfig(
    // Default local-only: do not attach shared TC to a hard-coded Linux bridge (`br0`) on Android.
    val enableShared: Boolean = false,
    // Downstream tether/hotspot interfaces used only when [enableShared] is true.
    // Empty falls back to [DefaultAndroidTetherInterfaces].
    val sharedInterfaces: List<String> = emptyList(),
    // Optional shared-mode source exemptions so downstream hosts running their own proxy are not
    // double-proxied or handed Fake-IP.
    val sharedExcludeSourceCidr: List<String> = emptyList(),
    val sharedExcludeMacAddress: List<String> = emptyList(),
    // Must default to RespectPolicy so UID exclusions govern port-53 DNS in cgroup.bpf.c.
    val dnsMode: EbpfDnsMode = EbpfDnsMode.RespectPolicy,
    // Matches mihomo-ebpf's own local.ipv6 default (true) to prevent dual-stack IPv6 leakage.
    val enableIpv6: Boolean = true,
    // Keep RFC1918 / RFC6598 / link-local / ULA (USB RNDIS, LAN, ADB) off the proxy redirect.
    val bypassPrivateAddress: Boolean = true,
    // Emit CN-IP kernel bypass rule-set & provider; turning this off keeps the ebpf-in listener.
    val bypassCn: Boolean = true,
    // Exclude AID_DNS_TETHER (1052, Android tethering dnsmasq) to stop Fake-IP leaking to USB/Wi-Fi clients.
    val isolateTetheringDns: Boolean = true,
    // Exclude AID_SHELL (2000, non-root adbd & adb shell) so ADB debugging & USB shell stay off eBPF.
    val isolateAdb: Boolean = true,
    // Concrete UIDs resolved app-side via RootPackageShell/PackageManager (cmfa builds stub out
    // mihomo's include-package/exclude-package).
    val includeUid: List<Int> = emptyList(),
    val excludeUid: List<Int> = emptyList(),
    val includeAndroidUser: List<Int> = emptyList(),
) {
    companion object {
        /**
         * AOSP `AID_ROOT`: Android's system DNS resolver daemon (`netd`) issues upstream port-53
         * queries as UID 0 on behalf of apps calling `getaddrinfo()`. In `AcceptSelected` whitelist
         * mode with `local.dns-mode: respect_policy`, UID 0 must stay included so selected apps do
         * not leak DNS to the carrier resolver, while `UID_DNS_TETHER` (1052) stays isolated.
         */
        const val UID_NETD_ROOT: Int = 0

        /** AOSP `AID_DNS_TETHER`: Android tethering `dnsmasq` daemon. */
        const val UID_DNS_TETHER: Int = 1052

        /** AOSP `AID_SHELL`: non-root `adbd` and `adb shell` network stack. */
        const val UID_SHELL_ADB: Int = 2000

        /** System UIDs excluded by default to isolate USB/Wi-Fi tethering DNS and ADB. */
        val DefaultIsolatedSystemUids: List<Int> = listOf(UID_DNS_TETHER, UID_SHELL_ADB)

        /**
         * Standard Android USB/Wi-Fi tethering downstream interfaces for opt-in `shared` mode.
         * `mihomo-ebpf` silently waits for absent interfaces and skips the current default upstream.
         */
        val DefaultAndroidTetherInterfaces: List<String> =
            listOf("rndis0", "ncm0", "ap0", "wlan2", "softap0", "swlan0")

        /** Parses a comma/whitespace-separated user input string into deduplicated trimmed entries. */
        fun parseCsvEntries(raw: String): List<String> =
            raw.split(',', ';', '\n', '\r', '\t', ' ')
                .map(String::trim)
                .filter(String::isNotEmpty)
                .distinct()

        /**
         * Validates and normalizes an IPv4/IPv6 CIDR (or bare IP, auto-suffixed with `/32` or `/128`)
         * without performing any DNS resolution. Returns null for malformed entries so invalid UI input
         * cannot break `mihomo-ebpf` startup.
         */
        fun normalizeCidrOrNull(raw: String): String? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null
            val slash = trimmed.indexOf('/')
            if (slash < 0) {
                return when {
                    isValidIpv4(trimmed) -> "$trimmed/32"
                    isValidIpv6(trimmed) -> "$trimmed/128"
                    else -> null
                }
            }
            if (trimmed.indexOf('/', slash + 1) >= 0) return null
            val addr = trimmed.substring(0, slash)
            val prefix = trimmed.substring(slash + 1).toIntOrNull() ?: return null
            return when {
                isValidIpv4(addr) && prefix in 0..32 -> "$addr/$prefix"
                isValidIpv6(addr) && prefix in 0..128 -> "$addr/$prefix"
                else -> null
            }
        }

        /**
         * Validates and normalizes a 6-octet MAC address into lowercase colon-separated form
         * (`aa:bb:cc:dd:ee:ff`) expected by `mihomo-ebpf`'s `parseMAC`.
         */
        fun normalizeMacOrNull(raw: String): String? {
            val normalized = raw.trim().replace('-', ':').lowercase()
            return normalized.takeIf { MAC_REGEX.matches(it) }
        }

        private fun isValidIpv4(addr: String): Boolean {
            val parts = addr.split('.')
            if (parts.size != 4) return false
            return parts.all { part ->
                part.length in 1..3 &&
                    part.all(Char::isDigit) &&
                    (part.length == 1 || !part.startsWith('0')) &&
                    (part.toIntOrNull() ?: -1) in 0..255
            }
        }

        private fun isValidIpv6(addr: String): Boolean {
            if (!addr.contains(':') || addr.length > 45) return false
            if (addr.contains(":::")) return false
            val doubleColonCount = addr.split("::").size - 1
            if (doubleColonCount > 1) return false
            val halves = addr.split("::")
            val groups =
                halves.flatMap { half ->
                    if (half.isEmpty()) emptyList() else half.split(':')
                }
            if (groups.any { it.isEmpty() }) return false
            val lastIsIpv4 = groups.lastOrNull()?.contains('.') == true
            val hexGroups = if (lastIsIpv4) groups.dropLast(1) else groups
            if (lastIsIpv4 && !isValidIpv4(groups.last())) return false
            val totalSlots = hexGroups.size + if (lastIsIpv4) 2 else 0
            if (doubleColonCount == 0 && totalSlots != 8) return false
            if (doubleColonCount == 1 && totalSlots >= 8) return false
            return hexGroups.all { group -> group.length in 1..4 && group.all(::isHexDigit) }
        }

        private fun isHexDigit(ch: Char): Boolean =
            ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F'

        private val MAC_REGEX = Regex("^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
    }
}

@Serializable
enum class EbpfDnsMode(val coreValue: String) {
    @SerialName("respect_policy") RespectPolicy("respect_policy"),
    @SerialName("hijack") Hijack("hijack"),
    @SerialName("off") Off("off"),
}

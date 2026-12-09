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

@file:Suppress("FunctionName")

package com.github.yumeyucca.yumebox.screen.settings

import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.text.input.KeyboardType
import com.github.yumeyucca.yumebox.core.locale.YumeTxt
import com.github.yumeyucca.yumebox.core.model.EbpfConfig
import com.github.yumeyucca.yumebox.core.model.EbpfDnsMode
import com.github.yumeyucca.yumebox.presentation.component.*
import org.koin.androidx.compose.koinViewModel

/**
 * Root native eBPF "service config" sub-page. Exposes the local isolation, DNS policy, and opt-in
 * shared tethering controls that feed [com.github.yumeyucca.yumebox.runtime.service.session.EbpfOverride].
 * Shares [NetworkSettingsViewModel] with the network settings picker screen.
 */
@Composable
fun EbpfServiceOptionsScreen() {
    val viewModel = koinViewModel<NetworkSettingsViewModel>()
    val screen by viewModel.ebpfOptionsScreenState.collectAsState()

    ServiceOptionsPage(YumeTxt.NetworkSettings.EbpfOptions.Title) {
        item {
            Title(YumeTxt.NetworkSettings.EbpfOptions.LocalSectionTitle)
            AppCard {
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.IsolateTetheringAndAdbTitle,
                    checked = screen.isolateTetheringAndAdb,
                    onCheckedChange = viewModel::onEbpfIsolateTetheringAndAdbChange,
                )
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.BypassPrivateAddressTitle,
                    checked = screen.bypassPrivateAddress,
                    onCheckedChange = viewModel::onEbpfBypassPrivateAddressChange,
                )
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.BypassCnTitle,
                    checked = screen.bypassCn,
                    onCheckedChange = viewModel::onEbpfBypassCnChange,
                )
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.Ipv6Title,
                    checked = screen.enableIpv6,
                    onCheckedChange = viewModel::onEbpfEnableIpv6Change,
                )
            }
            SectionSummary(YumeTxt.NetworkSettings.EbpfOptions.LocalSectionSummary)
        }
        item {
            Title(YumeTxt.NetworkSettings.EbpfOptions.DnsSectionTitle)
            AppCard {
                PreferenceEnumItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.DnsModeTitle,
                    currentValue = screen.dnsMode,
                    values = listOf(EbpfDnsMode.RespectPolicy, EbpfDnsMode.Hijack, EbpfDnsMode.Off),
                    onValueChange = viewModel::onEbpfDnsModeChange,
                    label = ::ebpfDnsModeLabel,
                )
            }
            SectionSummary(YumeTxt.NetworkSettings.EbpfOptions.DnsSectionSummary)
        }
        item {
            Title(YumeTxt.NetworkSettings.EbpfOptions.SharedSectionTitle)
            AppCard {
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.EnableSharedTitle,
                    checked = screen.enableShared,
                    onCheckedChange = viewModel::onEbpfEnableSharedChange,
                )
                if (screen.enableShared) {
                    val effectiveInterfaces =
                        screen.sharedInterfaces.ifEmpty { EbpfConfig.DefaultAndroidTetherInterfaces }
                    TextInputArrowItem(
                        title = YumeTxt.NetworkSettings.EbpfOptions.SharedInterfacesTitle,
                        value = effectiveInterfaces.joinToString(", "),
                        keyboardType = KeyboardType.Text,
                        onConfirm = viewModel::onEbpfSharedInterfacesChange,
                    )
                    TextInputArrowItem(
                        title = YumeTxt.NetworkSettings.EbpfOptions.SharedExcludeSourceCidrTitle,
                        value = screen.sharedExcludeSourceCidr.joinToString(", "),
                        keyboardType = KeyboardType.Text,
                        onConfirm = viewModel::onEbpfSharedExcludeSourceCidrChange,
                    )
                    TextInputArrowItem(
                        title = YumeTxt.NetworkSettings.EbpfOptions.SharedExcludeMacAddressTitle,
                        value = screen.sharedExcludeMacAddress.joinToString(", "),
                        keyboardType = KeyboardType.Text,
                        onConfirm = viewModel::onEbpfSharedExcludeMacAddressChange,
                    )
                }
            }
            SectionSummary(YumeTxt.NetworkSettings.EbpfOptions.SharedSectionSummary)
        }
    }
}

private fun ebpfDnsModeLabel(mode: EbpfDnsMode): String =
    when (mode) {
        EbpfDnsMode.RespectPolicy -> YumeTxt.NetworkSettings.EbpfOptions.DnsRespectPolicy
        EbpfDnsMode.Hijack -> YumeTxt.NetworkSettings.EbpfOptions.DnsHijack
        EbpfDnsMode.Off -> YumeTxt.NetworkSettings.EbpfOptions.DnsOff
    }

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

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.layout.Column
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
 * Root native eBPF "service config" sub-page. Mirrors [TunServiceOptionsScreen]'s Miuix card rhythm
 * and exposes explicit toggles for local stack isolation, kernel routing, DNS policy, and opt-in
 * shared tethering controls. Shares [NetworkSettingsViewModel] with the network settings screen.
 */
@Composable
fun EbpfServiceOptionsScreen() {
    val viewModel = koinViewModel<NetworkSettingsViewModel>()
    val screen by viewModel.ebpfOptionsScreenState.collectAsState()
    val controlsEnabled = !screen.disableAllOverride
    val hasUidIsolation = screen.isolateTetheringDns || screen.isolateAdb
    val dnsSummary =
        if (hasUidIsolation && screen.dnsMode == EbpfDnsMode.Hijack) {
            YumeTxt.NetworkSettings.EbpfOptions.DnsHijackConflictSummary
        } else {
            YumeTxt.NetworkSettings.EbpfOptions.DnsSectionSummary
        }

    ServiceOptionsPage(YumeTxt.NetworkSettings.EbpfOptions.Title) {
        if (screen.disableAllOverride) {
            item { SectionSummary(YumeTxt.NetworkSettings.EbpfOptions.DisableOverrideNotice) }
        }
        item {
            Title(YumeTxt.NetworkSettings.EbpfOptions.LocalSectionTitle)
            AppCard {
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.IsolateTetheringDnsTitle,
                    checked = screen.isolateTetheringDns,
                    enabled = controlsEnabled,
                    onCheckedChange = viewModel::onEbpfIsolateTetheringDnsChange,
                )
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.IsolateAdbTitle,
                    checked = screen.isolateAdb,
                    enabled = controlsEnabled,
                    onCheckedChange = viewModel::onEbpfIsolateAdbChange,
                )
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.BypassPrivateAddressTitle,
                    checked = screen.bypassPrivateAddress,
                    enabled = controlsEnabled,
                    onCheckedChange = viewModel::onEbpfBypassPrivateAddressChange,
                )
            }
            SectionSummary(YumeTxt.NetworkSettings.EbpfOptions.LocalSectionSummary)
        }
        item {
            Title(YumeTxt.NetworkSettings.EbpfOptions.RoutingSectionTitle)
            AppCard {
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.BypassCnTitle,
                    checked = screen.bypassCn,
                    enabled = controlsEnabled,
                    onCheckedChange = viewModel::onEbpfBypassCnChange,
                )
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.Ipv6Title,
                    checked = screen.enableIpv6,
                    enabled = controlsEnabled,
                    onCheckedChange = viewModel::onEbpfEnableIpv6Change,
                )
            }
            SectionSummary(YumeTxt.NetworkSettings.EbpfOptions.RoutingSectionSummary)
        }
        item {
            Title(YumeTxt.NetworkSettings.EbpfOptions.DnsSectionTitle)
            AppCard {
                PreferenceEnumItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.DnsModeTitle,
                    currentValue = screen.dnsMode,
                    values = listOf(EbpfDnsMode.RespectPolicy, EbpfDnsMode.Hijack, EbpfDnsMode.Off),
                    enabled = controlsEnabled,
                    onValueChange = viewModel::onEbpfDnsModeChange,
                    label = ::ebpfDnsModeLabel,
                )
            }
            SectionSummary(dnsSummary)
        }
        item {
            Title(YumeTxt.NetworkSettings.EbpfOptions.SharedSectionTitle)
            AppCard {
                PreferenceSwitchItem(
                    title = YumeTxt.NetworkSettings.EbpfOptions.EnableSharedTitle,
                    checked = screen.enableShared,
                    enabled = controlsEnabled,
                    onCheckedChange = viewModel::onEbpfEnableSharedChange,
                )
                AnimatedVisibility(
                    visible = screen.enableShared,
                    enter = fadeIn() + expandVertically(),
                    exit = fadeOut() + shrinkVertically(),
                ) {
                    val effectiveInterfaces =
                        screen.sharedInterfaces.ifEmpty { EbpfConfig.DefaultAndroidTetherInterfaces }
                    val unsetLabel = YumeTxt.NetworkSettings.EbpfOptions.UnsetPlaceholder
                    Column {
                        TextInputArrowItem(
                            title = YumeTxt.NetworkSettings.EbpfOptions.SharedInterfacesTitle,
                            value = effectiveInterfaces.joinToString(", "),
                            keyboardType = KeyboardType.Text,
                            enabled = controlsEnabled,
                            onConfirm = viewModel::onEbpfSharedInterfacesChange,
                        )
                        TextInputArrowItem(
                            title = YumeTxt.NetworkSettings.EbpfOptions.SharedExcludeSourceCidrTitle,
                            value = screen.sharedExcludeSourceCidr.joinToString(", "),
                            keyboardType = KeyboardType.Text,
                            enabled = controlsEnabled,
                            emptyPlaceholder = unsetLabel,
                            onConfirm = viewModel::onEbpfSharedExcludeSourceCidrChange,
                        )
                        TextInputArrowItem(
                            title = YumeTxt.NetworkSettings.EbpfOptions.SharedExcludeMacAddressTitle,
                            value = screen.sharedExcludeMacAddress.joinToString(", "),
                            keyboardType = KeyboardType.Text,
                            enabled = controlsEnabled,
                            emptyPlaceholder = unsetLabel,
                            onConfirm = viewModel::onEbpfSharedExcludeMacAddressChange,
                        )
                    }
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

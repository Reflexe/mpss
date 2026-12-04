// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

#pragma once

#include "mpss/defines.h"
#include <array>
#include <cstdint>

namespace mpss
{

/**
 * @brief Where a key is held, and therefore what holding it is worth.
 *
 * A backend decides only which of these a key obtained. Whether that counts as hardware backing,
 * and how it is described, are answered once in @ref storage_tiers rather than at each place a key
 * pair is constructed.
 *
 * The numbers are written out because the OpenSSL provider reports them as the "storage_tier"
 * parameter, where a consumer built against a different version of this header reads them. Append
 * new tiers at the end and give them the next number; never renumber a tier and never give a
 * retired tier's number to a new one, or an old consumer will read a tier as a different tier.
 *
 * They are names, not a rank. Compare a tier for equality; never order it. The numbers run in
 * increasing protection within a platform, which makes `tier >= windows_tpm` look right and pass a
 * test on one platform, and then accept apple_keychain and android_software as stronger than a TPM.
 * Compare against a requested minimum with @ref meets_minimum_isolation; hardware backing
 * is reported separately by @ref StorageTierInfo::is_hardware_backed.
 */
// NOLINTNEXTLINE(readability-enum-initial-value) - count is left implicit so that it follows the last tier.
enum class StorageTier : std::uint8_t
{
    unknown = 0,                     /**< The tier could not be established. */
    windows_software = 1,            /**< Windows software key storage. */
    windows_vbs = 2,                 /**< Windows Virtualization Based Security. */
    windows_tpm = 3,                 /**< Windows TPM-backed key storage. */
    apple_keychain = 4,              /**< Apple Keychain, without the Secure Enclave. */
    apple_secure_enclave = 5,        /**< Apple Secure Enclave. */
    android_software = 6,            /**< Android key store, software security level. */
    android_unknown_secure = 7,      /**< Android secure hardware of a level the platform did not name. */
    android_trusted_environment = 8, /**< Android Trusted Environment. */
    android_strongbox = 9,           /**< Android StrongBox. */
    yubikey_piv = 10,                /**< YubiKey PIV secure element. */

    count /**< Not a tier. The number of them, so the table can be checked against this enum. */
};

/**
 * @brief The least protection a caller accepts for a key.
 *
 * The levels are ordered: a key that meets hardware also meets mixed and software, and a key that
 * meets mixed also meets software. Which level a storage tier meets is given by
 * @ref StorageTierInfo::isolation; test a key with @ref meets_minimum_isolation.
 */
// NOLINTNEXTLINE(readability-enum-initial-value) - count is left implicit so that it follows the last level.
enum class MinimumIsolation : std::uint8_t
{
    software = 0, /**< Any key, including one whose storage could not be established. */
    mixed = 1,    /**< Hardware-assisted isolation that shares the main processor with the operating system. */
    hardware = 2, /**< Security hardware that a compromised operating system cannot read the key from. */

    count /**< Not a level. The number of them. */
};

/** @brief Whether a value names one of the levels. */
[[nodiscard]]
constexpr bool is_valid_minimum_isolation(MinimumIsolation minimum) noexcept
{
    return MinimumIsolation::count > minimum;
}

/**
 * @brief What a storage tier is, as reported through @ref KeyInfo.
 */
struct StorageTierInfo
{
    StorageTier tier;
    bool is_hardware_backed;
    const char *description;
    MinimumIsolation isolation;
};

/**
 * @brief Every storage tier, and the answers it gives.
 *
 * `is_hardware_backed` is true when the private key is held outside the operating system's reach,
 * in storage the platform vendor classifies as secure hardware. Virtualization Based Security is
 * false despite not being exportable: its isolation rests on the hypervisor, and what protects the
 * key at rest depends on Secure Boot and on a TPM being present, neither of which MPSS can
 * establish. A tier is described even when it is not hardware backing, so a caller can tell the
 * false answers apart.
 *
 * `isolation` is the strongest @ref MinimumIsolation the tier meets. Meeting hardware is stricter
 * than `is_hardware_backed`: an Android Trusted Environment is hardware backed but only mixed,
 * because it runs on the main processor. Android before API level 31 cannot tell StrongBox from the
 * Trusted Environment and reports both as Unknown Secure, so it is mixed as well. A firmware TPM
 * runs within the main processor's security subsystem and protects less than a discrete TPM, but
 * Windows cannot tell the two apart, so both are hardware.
 */
inline constexpr std::array<StorageTierInfo, 11> storage_tiers = {
    StorageTierInfo{.tier = StorageTier::unknown,
                    .is_hardware_backed = false,
                    .description = "Unknown",
                    .isolation = MinimumIsolation::software},

    StorageTierInfo{.tier = StorageTier::windows_software,
                    .is_hardware_backed = false,
                    .description = "Software Protection",
                    .isolation = MinimumIsolation::software},
    StorageTierInfo{.tier = StorageTier::windows_vbs,
                    .is_hardware_backed = false,
                    .description = "Virtualization Based Security",
                    .isolation = MinimumIsolation::mixed},
    StorageTierInfo{.tier = StorageTier::windows_tpm,
                    .is_hardware_backed = true,
                    .description = "TPM Protection",
                    .isolation = MinimumIsolation::hardware},

    StorageTierInfo{.tier = StorageTier::apple_keychain,
                    .is_hardware_backed = false,
                    .description = "Keychain",
                    .isolation = MinimumIsolation::software},
    StorageTierInfo{.tier = StorageTier::apple_secure_enclave,
                    .is_hardware_backed = true,
                    .description = "Secure Enclave",
                    .isolation = MinimumIsolation::hardware},

    StorageTierInfo{.tier = StorageTier::android_software,
                    .is_hardware_backed = false,
                    .description = "Software",
                    .isolation = MinimumIsolation::software},
    StorageTierInfo{.tier = StorageTier::android_unknown_secure,
                    .is_hardware_backed = true,
                    .description = "Unknown Secure",
                    .isolation = MinimumIsolation::mixed},
    StorageTierInfo{.tier = StorageTier::android_trusted_environment,
                    .is_hardware_backed = true,
                    .description = "Trusted Environment",
                    .isolation = MinimumIsolation::mixed},
    StorageTierInfo{.tier = StorageTier::android_strongbox,
                    .is_hardware_backed = true,
                    .description = "StrongBox",
                    .isolation = MinimumIsolation::hardware},

    StorageTierInfo{.tier = StorageTier::yubikey_piv,
                    .is_hardware_backed = true,
                    .description = "YubiKey PIV",
                    .isolation = MinimumIsolation::hardware},
};

/**
 * @brief What a storage tier reports.
 * @param tier The tier a key obtained.
 * @return The row @ref storage_tiers holds for it, or the unknown row if it holds none.
 */
[[nodiscard]]
constexpr StorageTierInfo get_storage_tier_info(StorageTier tier) noexcept
{
    for (const StorageTierInfo &info : storage_tiers)
    {
        if (info.tier == tier)
        {
            return info;
        }
    }

    // A tier with no row is a tier this build does not know, which is not something to report as
    // protection. Spelled out rather than taken from the table, so that reordering the rows cannot
    // turn the answer for an unknown tier into hardware backing.
    return StorageTierInfo{.tier = StorageTier::unknown,
                           .is_hardware_backed = false,
                           .description = "Unknown",
                           .isolation = MinimumIsolation::software};
}

/**
 * @brief Whether a key's storage tier meets a requested minimum.
 * @param tier The tier a key obtained. A tier this build does not know counts as unknown.
 * @param minimum The least protection accepted.
 * @return true if the tier meets the minimum; false if it does not or the minimum is not a level.
 */
[[nodiscard]]
constexpr bool meets_minimum_isolation(StorageTier tier, MinimumIsolation minimum) noexcept
{
    return is_valid_minimum_isolation(minimum) && get_storage_tier_info(tier).isolation >= minimum;
}

// Every tier has a row, and every row answers for the tier it names. A tier added to the enum
// without a row fails to compile here rather than reporting an unknown protection at run time.
static_assert(storage_tiers.size() == static_cast<std::size_t>(StorageTier::count),
              "storage_tiers must hold exactly one row per StorageTier");
static_assert(
    [] {
        for (std::size_t i = 0; i < storage_tiers.size(); ++i)
        {
            const auto tier = static_cast<StorageTier>(i);
            if (storage_tiers.at(i).tier != tier || get_storage_tier_info(tier).tier != tier)
            {
                return false;
            }
        }
        return true;
    }(),
    "storage_tiers must be indexed by StorageTier and resolve to the tier asked for");

} // namespace mpss

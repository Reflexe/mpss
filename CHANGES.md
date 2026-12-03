# List of Changes

## Version 3.0.0

- Added a minimum isolation level: the least protection a caller accepts for a key. `MinimumIsolation` has three levels, `software`, `mixed`, and `hardware`; `StorageTierInfo::isolation` gives the strongest level each storage tier meets, and `meets_minimum_isolation` tests a tier against a level. `KeyPair::Create`, `KeyPair::Open`, `is_algorithm_available`, and `get_available_algorithms` take a minimum as an optional last argument, which defaults to `software` and so accepts every key.
- `KeyPair::Open` returns a key only if its storage tier meets the minimum; a key that does not stays stored. `KeyPair::Create` places a key only in storage that meets the minimum: the Windows backend tries only the providers that can meet it, and every YubiKey key meets `hardware`. The Apple and Android backends do not yet select storage by protection, and refuse a minimum above `software`. A created key that does not meet the minimum is deleted, and if deleting it fails, the error says that it remains stored under the name.
- A level is stricter than `is_hardware_backed`: Android Trusted Environment keys are hardware backed but meet only `mixed`, and before API level 31 Android reports StrongBox keys as Unknown Secure, which also meets only `mixed`.
- On Windows, a key in the TPM provider is reported as `StorageTier::windows_tpm` only if the provider reports that it is hardware, and as `StorageTier::unknown` otherwise.
- This release is not binary compatible with 2.x: the new arguments change the exported functions, so applications that use the shared libraries must be rebuilt. Source that calls these functions compiles unchanged, with two exceptions. `&mpss::get_available_algorithms` now has a `MinimumIsolation` parameter. Passing `{}` as the second argument of `KeyPair::Open(name, ...)` or `is_algorithm_available(algorithm, ...)` now selects the default minimum, where it used to name an empty backend and fail.

## Version 2.1.1

- Fixed the shared OpenSSL provider on Windows when built with a CMake generator other than Visual Studio, such as Ninja, which vcpkg uses. The DLL did not export `OSSL_provider_init`, so OpenSSL could not load it, and a program that referenced `OSSL_provider_init` to register the provider failed to link. The DLL now exports it with every generator.
- Documented how to load the shared provider with `OSSL_PROVIDER_load`: by the library's full path, or by the name `mpss_openssl` on Windows or `libmpss_openssl` on Linux and macOS, with `_debug` appended for Debug builds, from OpenSSL's provider search path.
- Added the `win-ninja-x64-shared` preset, which builds the shared libraries with Ninja, as vcpkg does, and a test that loads the shared provider from its file.

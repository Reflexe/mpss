# List of Changes

## Version 3.0.0

- Added a minimum isolation level: the least protection a caller accepts for a key. `MinimumIsolation` has three levels, `software`, `mixed`, and `hardware`; `StorageTierInfo::isolation` gives the strongest level each storage tier meets, and `meets_minimum_isolation` tests a tier against a level. `KeyPair::Create`, `KeyPair::Open`, `is_algorithm_available`, and `get_available_algorithms` take a minimum as an optional last argument, which defaults to `software` and so accepts every key.
- `KeyPair::Open` returns a key only if its storage tier meets the minimum; a key that does not stays stored. `KeyPair::Create` likewise returns only a key that meets the minimum: the Windows backend tries the providers that can meet it, strongest first, and every YubiKey key meets `hardware`. The Apple and Android backends do not yet select storage by protection, and refuse a minimum above `software`. A created key that does not meet the minimum is deleted, and if deleting it fails, the error says that the key may remain stored under the name.
- Meeting `hardware` is stricter than `is_hardware_backed`: Android Trusted Environment keys are hardware backed but meet only `mixed`, and before API level 31 Android reports StrongBox keys as Unknown Secure, which also meets only `mixed`.
- On Windows, a key in the TPM provider is reported as `StorageTier::windows_tpm` only if the provider reports that it is hardware, and as `StorageTier::unknown` otherwise.
- This release is not binary compatible with 2.x: the new arguments change the exported functions, so applications that use the shared libraries must be rebuilt. Source that calls these functions with ordinary arguments compiles unchanged. These uses change:
  - A pointer to `KeyPair::Create`, `KeyPair::Open`, `is_algorithm_available`, or `get_available_algorithms` now has the extra `MinimumIsolation` parameter, so code that names the old pointer type no longer compiles.
  - A `{}` argument where a backend name used to be selects a different function. `KeyPair::Open(name, {})` and `is_algorithm_available(algorithm, {})` now use the default minimum, and `KeyPair::Create(name, algorithm, {}, {})` now creates a key in the default backend. All three used to name an empty backend and fail.
  - `StorageTierInfo` has a fourth member, `isolation`, after `description`. Code that initializes it with three values still compiles; a structured binding of its members needs a fourth name.

## Version 2.1.1

- Fixed the shared OpenSSL provider on Windows when built with a CMake generator other than Visual Studio, such as Ninja, which vcpkg uses. The DLL did not export `OSSL_provider_init`, so OpenSSL could not load it, and a program that referenced `OSSL_provider_init` to register the provider failed to link. The DLL now exports it with every generator.
- Documented how to load the shared provider with `OSSL_PROVIDER_load`: by the library's full path, or by the name `mpss_openssl` on Windows or `libmpss_openssl` on Linux and macOS, with `_debug` appended for Debug builds, from OpenSSL's provider search path.
- Added the `win-ninja-x64-shared` preset, which builds the shared libraries with Ninja, as vcpkg does, and a test that loads the shared provider from its file.

# List of Changes

## Version 3.0.0

- Added a minimum isolation level: the least protection a caller accepts for a key. `MinimumIsolation` has three levels, `software`, `mixed`, and `hardware`; `StorageTierInfo::isolation` gives the strongest level each storage tier meets, and `meets_minimum_isolation` tests a tier against a level. `KeyPair::Create`, `KeyPair::Open`, `is_algorithm_available`, and `get_available_algorithms` take a minimum as an optional last argument, which defaults to `software` and so accepts every key.
- `KeyPair::Open` returns a key only if its storage tier meets the minimum; a key that does not stays stored. `KeyPair::Create` likewise returns only a key that meets the minimum. Windows tries the providers that can meet it, strongest first. Apple uses only the Secure Enclave above `software`. Android meets `hardware` only with StrongBox, where Android creates only P-256 keys; for `mixed` it creates the key as usual and deletes it if the key store put it in software. Every YubiKey key meets `hardware`. A created key that does not meet the minimum is deleted, and if deleting it fails, the error says that the key may remain stored under the name.
- Deprecated `ecdsa_secp256r1_sha256`, which will be removed in a future release. Creating or opening such a key logs a warning.
- Meeting `hardware` is stricter than `is_hardware_backed`: Android Trusted Environment keys are hardware backed but meet only `mixed`, and before API level 31 Android reports StrongBox keys as Unknown Secure, which also meets only `mixed`.
- On Windows, a key in the TPM provider is reported as `StorageTier::windows_tpm` only if the provider reports that it is hardware, and as `StorageTier::unknown` otherwise.
- This release is not binary compatible with 2.x: the new arguments change the exported functions, so applications that use the shared libraries must be rebuilt. Source that calls these functions with ordinary arguments compiles unchanged. These uses change:
  - A pointer to `KeyPair::Create`, `KeyPair::Open`, `is_algorithm_available`, or `get_available_algorithms` now has the extra `MinimumIsolation` parameter, so code that names the old pointer type no longer compiles.
  - A `{}` argument where a backend name used to be selects a different function. `KeyPair::Open(name, {})` and `is_algorithm_available(algorithm, {})` now use the default minimum, and `KeyPair::Create(name, algorithm, {}, {})` now creates a key in the default backend. All three used to name an empty backend and fail.
  - `StorageTierInfo` has a fourth member, `isolation`, after `description`. Code that initializes it with three values still compiles; a structured binding of its members needs a fourth name.
  - On Android, `mpss.jar` must come from the same release as the native library, which calls a Java method whose signature changed.
- The vcpkg baseline selects OpenSSL 3.5, a long-term support release, since 3.6 has reached end of life, and zlib 1.4, which YubiKey builds use.
- The Android presets use NDK 30 and compile the Java sources against SDK platform 37.0; `cmake -P scripts/bootstrap_android_sdk.cmake` installs them. `MPSS_ANDROID_COMPILE_API` takes the platform version as the SDK names it, such as `36` or `37.0`.

## Version 2.1.1

- Fixed the shared OpenSSL provider on Windows when built with a CMake generator other than Visual Studio, such as Ninja, which vcpkg uses. The DLL did not export `OSSL_provider_init`, so OpenSSL could not load it, and a program that referenced `OSSL_provider_init` to register the provider failed to link. The DLL now exports it with every generator.
- Documented how to load the shared provider with `OSSL_PROVIDER_load`: by the library's full path, or by the name `mpss_openssl` on Windows or `libmpss_openssl` on Linux and macOS, with `_debug` appended for Debug builds, from OpenSSL's provider search path.
- Added the `win-ninja-x64-shared` preset, which builds the shared libraries with Ninja, as vcpkg does, and a test that loads the shared provider from its file.

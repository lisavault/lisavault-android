# LisaVault for Android

The Android app of LisaVault, an end-to-end encrypted password manager. Your vault is encrypted
on your phone with a key derived from your master password; the server stores only ciphertext.
This repository is the source of the app published on
[Google Play](https://play.google.com/store/apps/details?id=com.lisavaultt.app).

Kotlin + Jetpack Compose. Autofill for apps and websites, passkeys (Android 14+), biometric
unlock, a password generator, authenticator codes, Send, import and export.

## Building

Needs JDK 17 or newer and the Android SDK (compileSdk 36).

```bash
./gradlew :app:testDebugUnitTest    # unit tests, on the JVM — no emulator needed
./gradlew :app:assembleDebug        # → app/build/outputs/apk/debug/
./gradlew :app:assembleRelease      # minified; signed with the debug key unless you add your own
```

A release build also checks that its version has release notes, which live in the
[web app](https://github.com/lisavault/lisavault-web) (they feed the site's "What's new" page).
Clone it beside this repository, into a folder named `bitsaver-webfrontend` (the project's
original internal name, which the build expects):

```bash
git clone https://github.com/lisavault/lisavault-web bitsaver-webfrontend
git clone https://github.com/lisavault/lisavault-android
```

A debug build talks to a server on `http://localhost:3088` (use `adb reverse tcp:3088 tcp:3088`
from a device). The LisaVault server is not open source.

Release signing reads `app/keystore.properties` (not in this repository) or the
`BITSAVER_STORE_FILE` / `BITSAVER_STORE_PASSWORD` / `BITSAVER_KEY_ALIAS` / `BITSAVER_KEY_PASSWORD`
environment variables. A build you sign yourself cannot update the Play version.

## The encryption code

`app/src/main/java/com/lisavault/app/crypto/` is a Kotlin implementation of the same format as the
[web app's](https://github.com/lisavault/lisavault-web) `src/lib/crypto/` (specification:
[lisavault-crypto](https://github.com/lisavault/lisavault-crypto)). `CryptoParityTest` checks it
byte for byte against test vectors produced by the web implementation, in
`app/src/test/resources/crypto-vectors.json`. Note that the string `bitsaver` inside the crypto
code is part of the format (the product's original internal name) and cannot be changed.

## Licence

GPL-3.0-only — see [LICENSE](LICENSE). The LisaVault name and logo are trademarks and are not
covered by the licence: a modified build must not be published under them.

Copyright © AttainIt Solutions LLC. Security issues: see [SECURITY.md](SECURITY.md).

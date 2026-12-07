# Changelog

## 1.2.0

### Upgrade notes

- **Swift Package Manager.** The package no longer sets unsafe build flags, so it resolves as a
  versioned dependency: `.package(url: "https://github.com/nandee-ai/MobShield-iOS", from: "1.2.0")`.
- **Reports with a challenge need a completed scan.** `currentReport(challenge:)` and
  `currentAttestedReport(challenge:attester:)` throw `MobShieldReportError.noCompletedScan` when
  MobShield is not running or no scan has finished.
- **Scoring changed.** Correlated signals are combined instead of added, so totals for the same
  signals can be lower than in 1.1.2. See [docs/scoring.md](docs/scoring.md).
- **Method swizzle detection** reports a watched method whose implementation is outside its class's
  image and the system images. An SDK that replaces one of the default methods is reported; set
  `hookSwizzleBaselines` to change the list.
- `nativeTimeoutMs` on the jailbreak, hooks and debugger modules is unused; native checks run to
  completion.
- The repository moved to `nandee-ai/MobShield-iOS`. Old URLs redirect.

### Added

- **Attested reports.** Reports can carry a server-issued challenge and an App Attest assertion
  (`MobShieldAppAttest`, `currentAttestedReport`). Report schema is `report-2`. See
  [docs/report-attestation.md](docs/report-attestation.md).
- **Correlated-signal scoring** with `MobShieldConfig.signalGroups`, and `signalSetVersion`
  (`signals-2026.11.0`) in every report.
- **Integrity.** Team ID, distribution channel, binary encryption and App Store verification checks
  (`expectedTeamId`, `allowedDistributions`); `ios.integrity.check_unavailable` for a configured
  check that cannot run; and `IntegrityAnchors` for reading the values to configure. See
  [docs/detection/ios-integrity.md](docs/detection/ios-integrity.md).
- A warning is logged for signal names, `detectionTuning` entries and `signalGroups` entries that
  match no threat type.

### Changed

- The personalization header holds a public build ID and no key material; the script validates the
  values it writes.
- `MobShieldReporter.sign(_:key:)` and HMAC-signed reports are deprecated in favour of attested
  reports.
- App Store and TestFlight builds, which have no embedded profile, no longer produce provisioning
  or code signature signals.
- `application-identifier` is compared as `<prefix>.<bundle id>`.
- Image and thread name matching is limited to tool-specific names and ignores the app's own bundle
  path.
- File-system and process probes are skipped when the app runs on a Mac.
- `mobshield-verify.sh` compares the signing certificate digest when the binary is signed.
- `build-xcframeworks.sh` fails when a framework is not produced, and the reproducibility check
  compares every file.
- The sample app no longer includes a Frida gadget binary; the device runbook explains where to
  get one.

### Fixed

- The hooks module builds for a device.
- The exception-port check ignores ports owned by the app and releases the rights it receives.
- The debugger timing check uses unsigned arithmetic and the fastest of several runs.
- The provisioning profile parser looks for the end marker after the start marker.

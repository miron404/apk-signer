# APK Signer contributor instructions

## Start from the published code

- Use GitHub's `origin/main` as the base for new work. Fetch before creating a topic branch and check
  that it contains the target branch. Preserve any existing local work.

  ```sh
  git fetch origin
  git switch -c <topic> origin/main
  git merge-base --is-ancestor origin/main HEAD
  ```

- If continuing an existing topic or pull request, compare its head with the current target branch.
  Bring the target branch's changes into the topic before building or publishing it. Review the
  resulting diff for feature removals and storage regressions.
- Build 1008 from `fix/rotation-compatibility-capabilities` was based on `efdaf2e`, before shared
  profiles and Bulk signing migration. It skipped newer vault records when listing identities and
  exporting backups. Use the current `main` for recovery builds and new work on shared UID rotation.
- Commit finished repository changes and push the verified commit to GitHub. Follow the user's
  requested target branch. Verify the SHA on the remote after pushing. Use fast-forward pushes or
  a pull request. Never force-push, publish a release automatically, or commit signing material,
  vault backups, passwords, or generated APKs.

## Preserve signing and upgrade compatibility

- Retain Bulk signing migration, shared hybrid identities, package associations, and both
  signing lineages in each hybrid profile. Keep the exact certificates and share the key material
  only where a profile explicitly references it.
- Read existing vault formats including `AKR1` record versions 1 and 2, and encrypted backup
  payload versions 1–3. Exercise reopening an existing vault and restoring an archive with a shared
  owner, linked profiles, and their classical fallbacks. Treat missing identities or an incomplete
  export as failures.
- Keep the application ID, existing vault files and Android Keystore access compatible with an
  in-place update. An update needs a `versionCode` above the installed version and signing
  certificates accepted by Android on that device. A throwaway CI or debug signature cannot serve
  as a production update. Never ask a user to uninstall or clear app data to resolve an update
  failure involving a vault.
- Keep shared-UID packages outside the standard bulk flow. For an explicit shared-UID or work
  profile migration, check the installed package, UID group, signing history, permissions and
  capabilities. Use test keys and verify that PackageManager accepts the update and the profile
  owner retains control and data. A successful `apksigner verify` alone does not establish this.
  Keep rollback disabled by default.

## Verify the exact revision

```sh
./gradlew :app:assembleDebug
./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleRelease
./gradlew :app:connectedDebugAndroidTest
```

Use the SDK packages listed in the [build instructions](README.md#building). The debug APK is the
unit test signing fixture. CI publishes the arm64 release APK after the test gates pass.
Keep unit tests, lint, instrumentation, and the shared UID installation check in regular CI.
Record the tested commit, APK package and version code, and any tests that could not run. Exercise
real API 37 installation when changing v3.2 update behavior before claiming device compatibility.

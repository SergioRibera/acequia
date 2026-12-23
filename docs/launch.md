# Going to production

What is left between this tree and people depending on it, in order. The
state of every item, with its evidence, is in
[production-readiness.md](production-readiness.md); this page is only what
to do. Tick a box when it was done, not when it should work.

## 1. Keys

Created once, on a trusted machine, outside the repository. Losing either
one cannot be undone: keep two offline copies of each.

- [ ] **Android keystore.** Every later version has to be signed with it.

  ```sh
  umask 077
  keytool -genkeypair -v -keystore acequia-release.jks -alias acequia \
    -keyalg RSA -keysize 4096 -validity 10950
  base64 -w0 acequia-release.jks    # the secret ANDROID_KEYSTORE_B64
  ```

  It asks for one password: store it as both `ANDROID_STORE_PASSWORD` and
  `ANDROID_KEY_PASSWORD`. `ANDROID_KEY_ALIAS` is `acequia`.

- [ ] **Update key**, as [release-signing.md](ops/release-signing.md#release-manifest)
  describes. Both halves are secrets of the repository **before** the first
  release: devices installed from a build without it are told of new versions but
  never install them.

## 2. Repository

- [x] Create it, empty: <https://github.com/SergioRibera/acequia>.
- [ ] Push `main` only (`git push origin main`), never with `--mirror` or
  `--all`: a working copy can hold private references of editors.
- [ ] Turn on private vulnerability reports (Settings > Security):
  [SECURITY.md](../SECURITY.md) sends people there.
- [ ] Store the secrets of [release-signing.md](ops/release-signing.md):
  the four of Android, `UPDATE_SIGNING_KEY` and `UPDATE_PUBLIC_KEY`; the
  rest are optional.
- [ ] Protect `main` and the tags `v*`.
- [ ] CI passes on GitHub. It has only run locally, job by job.

## 3. Rehearsal

- [ ] Run the `release` workflow by hand with an empty tag: it builds every
  artifact and publishes nothing.
- [ ] Install what it built on a clean Linux machine and on a phone.
- [ ] A coordinator on a public server, by [install.md](ops/install.md) and
  [tls-proxy.md](ops/tls-proxy.md) to the letter, and `acequia-coordinator
  doctor` without errors.
- [ ] A backup restored on another machine ([backup.md](ops/backup.md#restoring)).

## 4. First version

- [ ] [Making a release](release-policy.md#making-a-release), as `0.1.0`:
  before 1.0, commands and configuration may still change.
- [ ] Verify a downloaded file ([verify-release.md](ops/verify-release.md)).
- [ ] Publish `0.1.1` soon after, however small, to see a real update
  arrive and install.

## 5. Pilot

One organization that knows it is a pilot, 5 to 20 people on Linux and
Android, for four weeks.

- [ ] The table of [field-test.md](ops/field-test.md), at least cases 1 to
  5 and 8, and the day of battery.
- [ ] Alerts on the coordinator's metrics ([metrics.md](ops/metrics.md))
  and on the age of the newest backup.
- [ ] Sign-in with the provider the pilot uses. None was tried live yet.
- [ ] Every problem has an issue; none that loses access or data is open.

## 6. Before charging for it

- [ ] A contract that says what is supported and what is not, and terms
  and a privacy text reviewed by a lawyer where you sell.
- [ ] Who answers, how, and in how long. [SUPPORT.md](../SUPPORT.md)
  promises volunteers only.
- [ ] For customers with replicas: 72 hours of the load test on Postgres,
  with the replicas on separate machines ([postgres.md](ops/postgres.md)).
- [ ] For customers with Okta or Entra ID: SCIM against a live tenant
  ([scim.md](ops/scim.md)).

## Say it before you sell it

- macOS and Windows are previews that never ran; there is no iOS app.
- There was no external security audit.
- A network that blocks UDP cannot be used.
- If `org.key` leaks, the organization is created again and every device
  joins again.
- An exit node has no traffic limit per person.

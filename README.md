# caliptra-wasm

Run the [Caliptra](https://github.com/chipsalliance/caliptra-sw) root of trust
emulator and the [Caliptra subsystem MCU](https://github.com/chipsalliance/caliptra-mcu-sw)
emulator in the browser via WebAssembly.

**Releases: Caliptra 2.2 (pre-release), 2.1 (default), 2.0, and 1.1 and 1.0 hardware.** Pick one with the
Caliptra hardware version menu on the emulator page, or link to it with `?version=2.0`.
The page header shows the release and the exact upstream commits the loaded
build was made from.

| Release | Caliptra ROM / FMC / RT | MCU firmware |
| --- | --- | --- |
| 2.2 (pre-release) | 2.2.0 / 2.2.0 / 2.2.0 development builds, from `caliptra-2.2-dev` (built) | caliptra-mcu-sw `main-2.1`, hardware "latest" |
| 2.1 | 2.1.3 / 2.1.5 / 2.1.5 (built) | caliptra-mcu-sw `main-2.1` |
| 2.0 | 2.0.5 / 2.0.4 / 2.0.4 (built) | caliptra-mcu-sw `main` |
| 1.1 hardware | ROM 1.0.2, 1.1.1 or 1.2.0; runtime 1.0.2, 1.1.0, 1.2.5 or 1.3.2 (official releases, picked on the page) | none (core only) |
| 1.0 hardware | the same releases; ROM 1.0.2 by default | none (core only) |

Caliptra 1.x has no subsystem mode or MCU, so for 1.0 and 1.1 the page runs
the core only. Their ROM and firmware are not built: `build-wasm.sh` downloads
the official caliptra-sw GitHub releases listed in `versions/1.x/firmware.json`
and checks them against the hashes in caliptra-sw's README (the whole ROM, and
the FMC and runtime digests in the bundle's manifest, recomputed from the
image bytes). Every listed ROM boots every listed runtime on both 1.x
emulators. The pickers note when caliptra-sw's README lists a binary for other
hardware (e.g. ROM 1.1.1 and 1.2.0 are listed for 1.1 RTL only). ROM 1.2.1
is not listed, because it only boots runtime 1.3.2 and later.

With runtime 1.3, a **PQ.DevID identity** section runs the post-quantum
(ML-DSA-87) device identity flow: provision the seed (`SET_PQ_SEED`), then
read the public key, CSR and attested CSR, with the CSR and token offered as
downloads. 1.x computes ML-DSA in software, so each step takes 10 to 60
million emulated cycles; the page sends mailbox commands without blocking and
shows progress.

Mailbox commands are matched to each release by name, or else by ID (1.x
renamed some commands and numbered some ML-DSA commands differently). On 1.1
the menu also follows the picked runtime: `build-wasm.sh` reads each runtime
release's command list from caliptra-sw at that release's commit.

Mailbox commands that only some releases support are marked in the command
menu, e.g. "(2.1+)", and are disabled when running a release without them.
OCP LOCK was added in 2.1, so its option is hidden for 2.0.

Each command's form follows its request struct in that release's firmware.
Numbers can be decimal or `0x` hex, and a value that does not fit its field is
refused. `FIRMWARE_LOAD` and `FIRMWARE_VERIFY` take a bare firmware image
through **Raw hex**. On 1.x, `ECDSA384_VERIFY`, `LMS_VERIFY` and
`MLDSA87_SIGNATURE_VERIFY` read the message digest from the SHA accelerator, so
their forms take the message and the page hashes it there before sending the
command.

**Stop before loading firmware**, under Boot options, keeps Caliptra in the
ROM, where it takes the ROM's own mailbox commands. **Load firmware** then
carries the boot on. The menu marks the commands that only the ROM takes. This
is also where two flows start:

- **Manufacturing debug unlock** (2.x): tick **Request manufacturing debug
  unlock**, press Run and send `MANUF_DEBUG_UNLOCK_REQ_TOKEN`. The form's
  default token matches the emulator's fuse.
- **OCP LOCK** (2.1 and later): send `OCP_LOCK_REPORT_HEK_METADATA` in the ROM,
  load the firmware, then send `OCP_LOCK_INITIALIZE_MEK_SECRET`. The MEK
  commands work after that.

**Pause at status**, next to Run, stops the emulator in the cycle in which the
firmware reports the chosen status: a boot status of the Caliptra ROM, FMC or
runtime or, in Caliptra + MCU mode, an MCU ROM checkpoint or boot milestone.
Both processors stop there. The page shows the device's state as usual, and
you can step single cycles, send a mailbox command or pick the next status
before you press Run again. Some notes:

- The menu has every status that the firmware in the release's sources
  report. A plain boot does not reach all of them: the `UpdateReset` statuses,
  for example, need a firmware update.
- With **Start paused** ticked, Run stops before the first cycle, and a second
  press starts the boot.
- A command sent before the runtime is up runs the boot on first, up to the
  chosen status.
- In Caliptra + MCU mode, commands sent from the Caliptra mailbox panel do not
  stop at a status while they run. The same goes for the `CM_SHA_HASH` helper in
  both modes.

In Caliptra + MCU mode the **MCU mailbox** panel sends commands to the MCU
runtime through MCI mailbox 0. The MCU answers some itself (versions,
certificate chains, attestation evidence) and passes the cryptographic ones on
to Caliptra. It reports a failure without a reason, so the panel shows the
Caliptra error that the firmware printed to the UART, if any. The menu has the
commands that the default MCU runtime takes. Of the authorized commands, the
form covers the challenge; the others need a signature and go in as **Raw
hex**.

Upstream has not released 2.2: its ROM is at release candidate 1 and its
firmware is a development build. The menu marks it "(pre-release)", and the
page opens the newest release that is not a pre-release.

The site has five pages:

- **Emulator** (`www/index.html`): boot Caliptra core alone, or Caliptra + MCU
  in subsystem mode, with UART output, fuse/OTP editing, decoded mailbox
  responses, views of the key vault, fuse registers and OTP memory, an OTP DAI
  log, a fatal-error decoder, and a Provisioning section that certifies the
  device's identities (see [Provisioning](#provisioning)).
- **Test CA** (`www/ca.html`): a certificate authority in the browser, with an
  ML-DSA-87 root and an ECC P-384 root.
- **Integration tests** (`www/tests.html`): run caliptra-sw's integration tests
  in the browser. See [Integration tests](#integration-tests).
- **PK Hash Calculator** (`www/pk-hash.html`): compute vendor/owner PK hashes.
- **Debug Unlock Calculator** (`www/debug-unlock.html`).

## Provisioning

The **Test CA** page is a certificate authority that runs in the browser,
with no server behind it. It has two self-signed roots, one that signs with
ML-DSA-87 and one with ECDSA P-384, and it:

- checks PKCS#10 certificate requests (including proof of possession, for
  ML-DSA-87 and ECDSA P-384 keys) and issues certificates from them, copying
  the extensions the request asks for or applying a CA or end-entity profile;
- certifies a bare public key, for devices that only report one;
- signs a TBS (to-be-signed) certificate built elsewhere, returning the
  signature in the form Caliptra's mailbox takes along with the assembled
  certificate;
- keeps a log of what it issued, revokes certificates and produces CRLs;
- verifies certificate chains, in any order, up to its roots.

The CA's keys are fixed and public. The ML-DSA-87 key comes from the seed
`caliptra-wasm test CA ML-DSA-87!` (32 ASCII bytes, used as FIPS 204's key
generation seed) and the P-384 private scalar is the 48 ASCII bytes
`caliptra-wasm test CA ECC P-384 private key v001`; both are shown on the
page. Signing is deterministic too, so the roots are the same in every
browser, and issuing the same certificate twice gives the same bytes. Anyone
can sign with these keys, so the certificates are only good for exercising
provisioning flows.

The emulator page's **Provisioning** section runs a whole flow against that CA
in four steps (or one button): get the request from Caliptra, have the CA
issue the certificate, hand the certificate back through the mailbox, and
verify the chain. For an IDevID (the identity the manufacturer certifies) the
chain runs from the CA through the IDevID, LDevID and FMC alias to the
runtime alias certificate; for PQ.DevID it is the CA and the PQ.DevID
certificate.

The section offers each identity the loaded release has, by either of two
methods. One starts from a certificate request (CSR) that Caliptra signs. The
other starts from the public key alone: the CA signs a TBS certificate for it
and Caliptra assembles the certificate. Both end by storing the certificate
in Caliptra with the identity's `POPULATE` command. The table lists what each
method uses before that:

| Identity | Releases | Certificate request | Public key and TBS signing | Stored with |
| --- | --- | --- | --- | --- |
| IDevID, ECC P-384 | all | the ROM's CSR | `GET_IDEV_ECC384_INFO`, then `GET_IDEV_ECC384_CERT` | `POPULATE_IDEV_ECC384_CERT` |
| IDevID, ML-DSA-87 | 2.x | the ROM's CSR | `GET_IDEV_MLDSA87_INFO`; the CA assembles the certificate (first limit below) | `POPULATE_IDEV_MLDSA87_CERT` |
| PQ.DevID, ML-DSA-87 | 1.x, runtime 1.3 | `GET_PQ_CSR` | `GET_PQ_INFO`, then `GET_PQ_CERT` | `POPULATE_PQ_CERT` |

PQ.DevID needs its seed first: provision it in the emulator page's PQ.DevID
identity section before running either method.

The ROM only makes the IDevID CSR when the `GENERATE_IDEVID_CSR` manufacturing
flag is set in `CPTRA_DBG_MANUF_SERVICE_REG` before boot, which a
manufacturing tester does over JTAG. Tick **Provisioning: request the IDevID
CSR** under Boot options to set it. The ROM then hands the CSR to the SoC
through the mailbox and waits for the flag to clear, and the page collects
the CSR the way the tester would. On 2.x the ROM sends an envelope holding
the ECC and ML-DSA CSRs and an HMAC tag over them, and the page checks the
tag under the CSR HMAC key (the emulator uses caliptra-sw's default key).
Runtimes from 1.2 on can return the same CSR again later
(`GET_IDEV_ECC384_CSR`, `GET_IDEV_MLDSA87_CSR`). If the option was not ticked
there is no CSR and the page says so; the public key method works either way.

The other method needs no CSR. The CA builds a TBS certificate for the
public key Caliptra reports and signs it, and Caliptra assembles the
certificate from the TBS and the signature. The TBS takes the IDevID's
subject name, key identifier, UEID and path length from the LDevID
certificate, which names the IDevID as its issuer. A request can also go to
the Test CA page by hand (**Open the request in the Test CA tab**), and a
certificate issued there can be sent back.

Limits the flows run into, which the page explains when they happen:

- `GET_IDEV_MLDSA87_CERT` takes a TBS of at most 2820 bytes on 2.x. An
  ML-DSA-87 public key is 2592 bytes, and with the IDevID's own subject name
  and extensions the TBS comes to about 2970 bytes, so the CA assembles that
  certificate itself (the wrapping of TBS, algorithm and signature that
  Caliptra would do).
- `POPULATE_IDEV_ECC384_CERT` takes 1024 bytes, so by either method an ECC
  IDevID has to be certified by the ECC CA: an ML-DSA signature alone is 4627
  bytes.
- `POPULATE_IDEV_*_CERT` puts the certificate at the front of the runtime's
  DPE certificate chain, ahead of any it was given before, and the chain has
  no room for a second ML-DSA IDevID certificate. The page therefore stores an
  IDevID certificate once per boot, and verifies any later one without
  storing it.
- In Caliptra + MCU mode the MCU uses Caliptra's mailbox too, and its ROM
  stops with a fatal error if it finds the mailbox taken. Before its first
  command the page lets the MCU ROM finish booting and waits for the mailbox
  to go quiet.
- Caliptra + MCU mode has no IDevID CSR at boot (the MCU emulator's CSR
  download writes a file, which the browser build cannot do), so it offers
  the public key and TBS method only.

## Integration tests

The **Integration tests** page runs caliptra-sw's own integration tests in the
browser: the runtime, ROM, FMC, driver, hw-model, `caliptra-test` and FIPS
suites. Pick a suite and a test and press Run. The page shows the test's
output and, for a failed test, the panic message, a link to the source line
and the stack.

The tests come from a caliptra-sw checkout. `tools/build-test-bundle.sh`
compiles its test binaries, with Rust's test harness, for `wasm32-wasip1` and
writes a bundle: the binaries, the firmware ELF files that the tests load, and
`bundle.json`, which lists the tests and names the caliptra-sw commit. A
bundle has a name, `main` unless you give one:

```sh
tools/build-test-bundle.sh ~/src/caliptra-sw          # into www/tests/main/
tools/build-test-bundle.sh ~/src/caliptra-sw pr-123   # into www/tests/pr-123/
```

The script needs a checkout that builds for wasm32: upstream caliptra-sw
`main` from `f30291df`
([chipsalliance/caliptra-sw#4592](https://github.com/chipsalliance/caliptra-sw/pull/4592))
on. In older commits and on the release branches, `caliptra-builder` and
`caliptra-common` depend on crates that do not build for wasm32.

The page lists every test in the binaries, so a new test in caliptra-sw needs
no change in this repository. How a test runs:

- `www/test-worker.js` runs a test in a Web Worker, because tests step the
  emulator in a blocking loop.
- `www/wasi.js` gives the test its arguments, environment, output and files.
  The files are the bundle's firmware images, which the worker downloads when
  the test opens them. Some tests load a ROM, FMC or runtime image that was
  built for that test; it is among those files.

The page's address names the bundle and the test, so a link can open one:

```
tests.html?build=pr-123&suite=caliptra-runtime::runtime_integration_tests&test=test_boot::test_boot
```

`suite` is the name that cargo-nextest gives the test binary, and `test` the
test's name in it. `tools/test-links.py` turns the JUnit report of a CI run
into such links; the `link-failed-tests` action below runs it.

To run the tests of a bundle without a browser, all of them or those whose
name contains a word:

```sh
tools/wasm-test.mjs www/tests/main
tools/wasm-test.mjs www/tests/main test_aes_gcm_simple
```

### In another repository's CI

Three composite actions put the page in front of a repository's CI, such as
caliptra-sw's:

- `actions/build-test-site` runs the script in a job and writes a directory
  that any static host can serve: the page as `index.html`, its scripts, and
  the bundle in `tests/<name>/`. It can upload the directory to a Google Cloud
  Storage bucket and record that as a GitHub deployment.
- `actions/publish-test-site` uploads a directory that a job without
  credentials built, such as the job of a pull request from a fork.
- `actions/link-failed-tests` reads a test job's JUnit report and writes a
  link for each failed test to the job's summary.

Pin each to a commit of this repository, `<commit>` in the examples. The
examples assume three repository variables: `TEST_SITE_GCS` is
`gs://<bucket>/caliptra-sw`, `TEST_SITE_URL` is
`https://<bucket>.storage.googleapis.com/caliptra-sw`, and
`GCP_WORKLOAD_IDENTITY_PROVIDER` is the full name of the provider that the
job signs in to Google Cloud with:
`projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
The commands that create the bucket and the provider are further down.

The actions agree on where a commit's site is: under the bucket's prefix at
`<commit>` for a push, and at `pr/<head commit>` for a pull request.

A separate workflow builds and publishes the site for pushes and pull
requests, so the site is there whether or not the tests pass. A site that
cannot be built or published is a warning, so this job stays green; the
`strict` input makes it an error:

```yaml
name: Browser site
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-22.04
    permissions:
      contents: read
      id-token: write     # to sign in to Google Cloud
      deployments: write
    steps:
      - uses: actions/checkout@<commit>
      - uses: swenson/caliptra-wasm/actions/build-test-site@<commit>
        with:
          gcs: ${{ vars.TEST_SITE_GCS }}
          workload-identity-provider: ${{ vars.GCP_WORKLOAD_IDENTITY_PROVIDER }}
          environment: browser-tests
```

The job's summary links to the site, and the commit gets a deployment to
`browser-tests`, or to `browser-tests-preview` for a pull request.

A pull request from a fork gets no credentials, so its job cannot sign in.
The action then keeps the directory as an artifact, named
`<artifact>-<name>` after two of its inputs, and a second workflow publishes
that. GitHub runs a `workflow_run` workflow from the default branch
with the repository's credentials, whatever the pull request changed:

```yaml
name: Publish browser site
on:
  workflow_run:
    workflows: [Browser site]     # the first workflow's name
    types: [completed]
permissions:
  contents: read
jobs:
  publish:
    if: >-
      github.event.workflow_run.event == 'pull_request' &&
      github.event.workflow_run.head_repository.full_name != github.repository
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      actions: read       # to download the other run's artifact
      id-token: write
      deployments: write
    steps:
      - uses: swenson/caliptra-wasm/actions/publish-test-site@<commit>
        with:
          gcs: ${{ vars.TEST_SITE_GCS }}
          workload-identity-provider: ${{ vars.GCP_WORKLOAD_IDENTITY_PROVIDER }}
          environment: browser-tests
```

Add one step after the tests to each job that runs them with cargo-nextest,
in the emulator or on an FPGA. It needs no credentials:

```yaml
- uses: swenson/caliptra-wasm/actions/link-failed-tests@<commit>
  if: success() || failure()
  with:
    junit: /tmp/junit.xml     # where the job's nextest profile writes it
    url: ${{ vars.TEST_SITE_URL }}
    title: sw-emulator
```

The job's summary then lists the failed tests under the title, each a link
that opens the page on that test. With no failed test it has one link to the
page. A test that passed in the emulator can fail on an FPGA; its link runs it
in the emulator.

#### `build-test-site`

| Input | What it is | Default |
|---|---|---|
| `caliptra-sw` | Path of the caliptra-sw checkout. | `.` |
| `name` | The bundle's name: letters, digits, `_`, `.` and `-`. It is `tests/<name>/` in the site and `?build=<name>` in the page's address. | `main` |
| `features` | Cargo features to build the tests with, separated by commas or spaces, such as `slow_tests,itrng`. Each goes to the test packages that define it. | none |
| `site` | Directory to write to. Bundles with different names can share it. | `caliptra-test-site` in the runner's temporary directory |
| `suites` | Space-separated `package:test-target` pairs to build. | the list in `tools/build-test-bundle.sh` |
| `firmware` | Directory of the ELF files that `cargo run -p caliptra-builder -- --all_elfs` wrote. | they are built in the job |
| `gcs` | `gs://BUCKET[/PREFIX]` to upload the directory under. A pull request from a fork is not uploaded. | no upload |
| `path` | Where under `gcs` the site goes. | `pr/<head commit>` for a pull request, or else the workflow's commit |
| `workload-identity-provider` | The provider to sign in to Google Cloud with before the upload. | the job has signed in already |
| `service-account` | The service account to sign in as, if the provider does not grant the repository access itself. | none |
| `environment` | The GitHub environment that the upload is recorded as a deployment to, or `<environment>-preview` for a pull request. | no deployment |
| `commit` | The commit that the deployment is of. | the pull request's head, or else the workflow's commit |
| `github-token` | A token that can create the deployment. | the job's token |
| `artifact` | Keep the directory as the artifact `<artifact>-<name>` when it is not uploaded to a bucket. Empty for none. | `caliptra-test-site` |
| `strict` | `true` fails the step if the site is not built or not published. | `false`: a warning |

Its outputs are `site`, the directory, and `url`, the site's address if it
was uploaded. Notes:

- The job needs rustup and a checkout that builds for wasm32 (see above).
  The action sets up Node itself, and caches wasi-sdk and the OpenSSL build.
- `CALIPTRA_HW_REV`, `CPTRA_CI_ROM_VERSION`, `CPTRA_ROM_TYPE` and
  `FIPS_TEST_ROM_EXP_VERSION` come from the job's environment, as for
  `cargo test` in caliptra-sw. The bundle gives them to the tests.

A workflow may run the tests in several variants: jobs that differ in
Cargo features or in the four variables of the last note, such as a matrix of
ROM versions. A bundle holds one variant. Each job gives `build-test-site`
its `features` and a `name` of its own, with the variables in its
environment, and gives `link-failed-tests` the same `name`. The jobs upload
to the same place, so the commit has one site with a bundle per variant, and
a failed test's link opens the bundle of the job it failed in:

```yaml
strategy:
  matrix:
    include:
      - { name: rom-2.1.0-itrng, rom: 2.1.0, features: "slow_tests,itrng" }
      - { name: rom-2.1.1-etrng, rom: 2.1.1, features: slow_tests }
env:
  CALIPTRA_HW_REV: "2.1"
  CPTRA_CI_ROM_VERSION: ${{ matrix.rom }}
steps:
  # ... build the firmware into /tmp/caliptra-test-firmware and run the
  # tests with cargo-nextest ...
  - uses: swenson/caliptra-wasm/actions/build-test-site@<commit>
    if: success() || failure()     # also when a test failed
    with:
      name: ${{ matrix.name }}
      features: ${{ matrix.features }}
      firmware: /tmp/caliptra-test-firmware
      gcs: ${{ vars.TEST_SITE_GCS }}
      workload-identity-provider: ${{ vars.GCP_WORKLOAD_IDENTITY_PROVIDER }}
  - uses: swenson/caliptra-wasm/actions/link-failed-tests@<commit>
    if: success() || failure()
    with:
      junit: /tmp/junit.xml
      url: ${{ vars.TEST_SITE_URL }}
      name: ${{ matrix.name }}
      title: ${{ matrix.name }}
```

The page shows a bundle's name, its features and the values of those
variables next to the commit.

#### `publish-test-site`

| Input | What it is | Default |
|---|---|---|
| `gcs` | `gs://BUCKET[/PREFIX]` to upload under: what the building job gave `build-test-site`. | required |
| `path` | Where under `gcs` the site goes. Take it from what GitHub says about the run, never from the artifact's contents. | `pr/<head commit>` of the run that started this workflow |
| `workload-identity-provider` | The provider to sign in to Google Cloud with. | the job has signed in already |
| `service-account` | The service account to sign in as. | none |
| `artifact` | What the building jobs gave `build-test-site` as `artifact`. Every artifact of the run named `<artifact>-<name>` is published, as one site. | `caliptra-test-site` |
| `run-id` | The run that uploaded the artifact. | the run that started this workflow |
| `environment` | As for `build-test-site`. The deployment is to `<environment>-preview`. | no deployment |
| `commit` | The commit that the deployment is of. | the head commit of the run that started this workflow |
| `github-token` | A token that can read the run's artifacts and create the deployment. | the job's token |

Its output is `url`. Anyone can open a pull request, and the artifact comes
from the pull request's build, so the action treats it as something a
stranger wrote:

- It copies only `tests/<name>/bundle.json`, `<suite>.wasm` and
  `fw/<image>.elf`. Any other file in `tests/`, a link, or more than 5000
  files or 1 GiB fails the job before anything is uploaded.
- The page and its scripts come from this repository at the pinned commit,
  so a pull request cannot put a script of its own on the site.

#### `link-failed-tests`

| Input | What it is | Default |
|---|---|---|
| `junit` | cargo-nextest JUnit reports, separated by spaces or newlines. One that does not exist is skipped. | required |
| `url` | The address that the sites are published under: `https://BUCKET.storage.googleapis.com/PREFIX` for a `gcs` of `gs://BUCKET/PREFIX`. | required |
| `path` | Where under `url` the commit's site is. | as for `build-test-site` |
| `name` | The bundle's name, as given to `build-test-site`. | `main` |
| `title` | What ran the tests, for the heading. | none |

It reads the bundle from the site to tell which failed tests the page has. If
the site is not published yet, every failed test gets a link, and the page
says so when it has no such test. The step warns and passes if it cannot
write the links.

#### The bucket and the deployment

The bucket needs:

- objects that anyone can read (`roles/storage.objectViewer` for `allUsers`);
- a grant that lets the job create and replace objects
  (`roles/storage.objectAdmin` on the bucket), to the repository's identity
  in a Workload Identity Federation pool or to a service account that
  `service-account` names;
- a lifecycle rule, if old builds should be deleted.

These commands set that up for one repository, with a pool named `github`:

```sh
gcloud storage buckets create gs://<bucket> --project <project> --location <location> \
    --uniform-bucket-level-access --no-public-access-prevention
gcloud storage buckets add-iam-policy-binding gs://<bucket> \
    --member allUsers --role roles/storage.objectViewer
echo '{"rule": [{"action": {"type": "Delete"}, "condition": {"age": 14}}]}' > lifecycle.json
gcloud storage buckets update gs://<bucket> --lifecycle-file lifecycle.json

gcloud iam workload-identity-pools create github --project <project> --location global
gcloud iam workload-identity-pools providers create-oidc <provider> --project <project> \
    --location global --workload-identity-pool github \
    --issuer-uri https://token.actions.githubusercontent.com \
    --attribute-mapping 'google.subject=assertion.sub,attribute.repository=assertion.repository' \
    --attribute-condition "assertion.repository == '<owner>/<repository>'"
gcloud storage buckets add-iam-policy-binding gs://<bucket> --role roles/storage.objectAdmin \
    --member "principalSet://iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/github/attribute.repository/<owner>/<repository>"
```

The files are stored gzip-compressed, and GCS serves them compressed to
browsers. A bucket whose name has a dot is served at
`https://storage.googleapis.com/<bucket>`.

With `environment`, the pull request's page shows the deployment with a
button that opens the site, and the repository's Deployments page lists it.
GitHub creates the environment the first time. A deployment that cannot be
recorded is a warning; the site is published either way.

### Without the actions

`tools/build-test-bundle.sh` writes the same directory when `SITE_DIR` is set,
and `tools/upload-test-site.sh` uploads one:

```sh
SITE_DIR=/tmp/site tools/build-test-bundle.sh ~/src/caliptra-sw pr-123
tools/upload-test-site.sh /tmp/site gs://my-bucket/pr-123
```

Some notes:

- The script needs x86-64 Linux, rustup, Node 22+, Python 3, make and Perl. It
  downloads wasi-sdk to build OpenSSL, which the tests use. It builds every
  firmware image unless `CALIPTRA_PREBUILT_FW_DIR` has them already.
- Tests that depend on a 64-bit host are left out by their own `cfg`, and
  Rust's test harness skips `#[should_panic]` tests on wasm.
- hw-model's `multi_version_tests` are not built. They download released ROM
  and firmware, and WASI has no network.
- `build-wasm.sh` does not build a bundle, so the page that
  `.github/workflows/pages.yml` publishes has no tests to list.

## Upstream sources

Every release builds from upstream caliptra-sw and, for 2.x, caliptra-mcu-sw.
Both have the wasm32 changes: optional host-only dependencies, no filesystem
or `process::exit` in the emulated models, in-memory flash, and inspection
hooks for the UI.

| Release | Repo | Branch | Pinned at |
| --- | --- | --- | --- |
| 2.2 | [chipsalliance/caliptra-sw](https://github.com/chipsalliance/caliptra-sw/tree/caliptra-2.2-dev) | `caliptra-2.2-dev` | `f1da5f74`, 26 commits after the `rom-2.2.0rc1` tag (`9c4d5473`), with ROM and firmware changes made since the tag. `85354da4` (chipsalliance/caliptra-sw#4568) and later change the `SocManager` trait that caliptra-mcu-sw `main-2.1` implements, and do not build with it |
| 2.2 | [chipsalliance/caliptra-mcu-sw](https://github.com/chipsalliance/caliptra-mcu-sw/tree/main-2.1) | `main-2.1` | `a6d78d0c`, built for the hardware it calls "latest" |
| 2.1 | [chipsalliance/caliptra-sw](https://github.com/chipsalliance/caliptra-sw) | `main` | `7424bc51`, the last commit before chipsalliance/caliptra-sw#4418, which changes the `SocManager` trait that caliptra-mcu-sw `main-2.1` implements |
| 2.1 | [chipsalliance/caliptra-mcu-sw](https://github.com/chipsalliance/caliptra-mcu-sw/tree/main-2.1) | `main-2.1` | `a6d78d0c` |
| 2.0 | [chipsalliance/caliptra-sw](https://github.com/chipsalliance/caliptra-sw/tree/caliptra-2.0) | `caliptra-2.0` | `ccd21318`, after the merge of chipsalliance/caliptra-sw#4518 (PCR quote nonce hashed in the RTL's order) |
| 2.0 | [chipsalliance/caliptra-mcu-sw](https://github.com/chipsalliance/caliptra-mcu-sw) | `main` | `8e1f879a`, after the merge of chipsalliance/caliptra-mcu-sw#2492 (the emulated host is Caliptra's privileged mailbox user). `main` is caliptra-mcu-sw's 2.0 branch |
| 1.1, 1.0 | [chipsalliance/caliptra-sw](https://github.com/chipsalliance/caliptra-sw/tree/caliptra-1.x) | `caliptra-1.x` | `8422248b`, after the merges of chipsalliance/caliptra-sw#4403 (default features emulate 1.1 hardware, `hw-1.0` emulates 1.0) and chipsalliance/caliptra-sw#4519 (PCR quote nonce hashed in the RTL's order) |

Each release's MCU emulator uses the same caliptra-sw revision as its Caliptra
emulator. caliptra-mcu-sw `main` depends on caliptra-sw directly, by URL and
rev. `versions/2.0/Cargo.toml` uses the same rev, so Cargo resolves both to
one copy of the crates, and the MCU firmware is built against it too.

`main-2.1` takes caliptra-sw from its `core/caliptra-sw` submodule, which
defaults to the newer Core "latest". `versions/2.1/Cargo.toml` patches those
crates to the caliptra-sw rev above. `build-wasm.sh` builds the MCU firmware
with the submodule at the 2.1 baseline listed in `core/versions.toml`
(`757b7445`), since the MCU firmware does not build against newer caliptra-sw
`main`. `main-2.1` also selects the MCU hardware at build time from
`CALIPTRA_HW_REV`, which defaults to "latest";
`versions/2.1/.cargo/config.toml` and `build-wasm.sh` set it to `2.1`.

caliptra-mcu-sw has no 2.2 branch: `main-2.1` supports the 2.2 hardware under
the name "latest". 2.2 builds from it with `CALIPTRA_HW_REV=latest`
(`versions/2.2/.cargo/config.toml` and `build-wasm.sh`) and the submodule at
the "latest" Core in `core/versions.toml` (`cd4e3fe2`, five commits after the
`rom-2.2.0rc1` tag, with the same ROM and firmware sources).
`versions/2.2/Cargo.toml` patches the MCU emulator's caliptra-sw crates to the
caliptra-sw rev above, as 2.1 does.

## Layout

The crate source is shared by all releases; each release builds from its own
directory with its own pins:

- `src/`, `tools/src/`, `cfi-shim/`: the WASM crate, the host tools that
  generate the default images, and a no-asm stand-in for caliptra-cfi-lib.
  Release differences are `#[cfg(feature = ...)]` adapters: `caliptra-2-0`,
  `caliptra-2-1`, `caliptra-2-2`, and `caliptra-1x` for the code both 1.x
  builds share.
- `versions/<release>/Cargo.toml` and `versions/<release>/tools/Cargo.toml`:
  that release's dependency revisions, selecting its feature, plus its
  `rust-toolchain.toml` files. 2.0's tools use Rust 1.96, as caliptra-sw 2.0
  does, because they compile the 2.0 firmware. `versions/1.0/` and
  `versions/1.1/` have no tools; their `firmware.json` lists the official ROM
  and firmware releases to download instead. They differ only in the
  hardware model (1.0 enables caliptra-sw's `hw-1.0` feature).
- `src/emu_2x.rs` and `src/emu_1x.rs`: the 2.x emulators (core and MCU
  subsystem) and the core-only 1.x emulator, behind the same JS API.
- `ca/`: the test CA, a separate crate that does not depend on the Caliptra
  release (ML-DSA-87 from the `fips204` crate, ECDSA from `p384`, and its own
  small DER reader and writer). It is built once, into `www/ca/`.
  `www/ca-core.js` wraps it and keeps the CA's state (serial numbers and the
  issued certificates) in the browser's localStorage, shared by
  `www/ca-page.js` (the Test CA page) and `www/provision.js` (the emulator
  page's Provisioning section). The PK hash calculator and the Debug unlock
  page use the same module for SHA-2 and P-384, because the browser's own
  WebCrypto exists only on `localhost` and HTTPS origins.
- `www/mailbox-commands.js`: the mailbox command IDs and request forms, and
  `www/mcu-mailbox-commands.js`, those of the MCU mailbox.
- `www/tests.html`, `www/tests-page.js`, `www/test-worker.js`,
  `www/run-test.js` and `www/wasi.js`: the Integration tests page.
  `tools/build-test-bundle.sh` builds its bundles, `tools/wasm-test.mjs` runs
  them in Node, and `actions/build-test-site/`,
  `actions/publish-test-site/` and `actions/link-failed-tests/` are the
  actions for another repository's CI. See
  [Integration tests](#integration-tests).
- `www/`: the shared pages, plus `www/v<release>/` with each release's WASM
  module and default images, and `www/versions.json` listing what was built.
  The site icon's source is `www/favicon.svg`; after editing it, run
  `tools/make-favicons.py` (needs cairosvg and Pillow) to regenerate
  `favicon.ico` and `apple-touch-icon.png`.

The MCU ROM and runtime for a release are built from the caliptra-mcu-sw rev
pinned in `versions/<release>/Cargo.toml`. An MCU ROM from any other rev may
not run on that emulator (one from upstream `main`, for example, stops with
`ROM_OTP_INIT_NOT_IDLE`).

To add a release, add a `versions/<release>/` directory with a new feature,
cfg adapters where its APIs differ, and its upstream pins; `build-wasm.sh`, the
version menu and the tests pick it up from there.

### As a directory of another repository

All of these files can move into one directory of a larger repository. With
the directory named `caliptra-wasm/`:

1. Move everything except `.github/` into `caliptra-wasm/`. Keep it out of
   any Cargo workspace: the manifests in `caliptra-wasm/versions/`, `ca/` and
   `cfi-shim/` are packages of their own, so a workspace above them must list
   the directory under `exclude`.
2. Move the two workflows to the larger repository's `.github/workflows/`.
   - In `pages.yml`, change `WASM_DIR` at the top from `.` to
     `caliptra-wasm`. Its steps run in that directory.
   - In `test-site.yml`, remove `path: caliptra-wasm` from the first checkout
     step, so that the larger repository is checked out at the workspace's
     root and the files are at `caliptra-wasm/` as before.
   - Give both a filter, so that they run only for these files:
     `paths: [caliptra-wasm/**, .github/workflows/pages.yml]`, with each
     workflow's own name.
3. Decide where `www/` is served. `pages.yml` deploys it to GitHub Pages, and
   a repository has one Pages site. If the larger repository's is taken,
   replace the two deploy steps with an upload to another static host.
4. In the repositories that use the actions, change each `uses:` to
   `<owner>/<repository>/caliptra-wasm/actions/<action>@<commit>`. The
   actions run the scripts in `tools/` by a path relative to themselves, so
   nothing else changes.

To check the move, start both workflows by hand from the Actions tab.
`pages.yml` builds every release and runs the browser tests, and
`test-site.yml` builds a bundle with the action and runs tests from it.

## Building

Requirements: rustup, [wasm-pack](https://rustwasm.github.io/wasm-pack/),
Python 3, and git.

```sh
./build-wasm.sh                       # every release
CALIPTRA_VERSIONS=2.1 ./build-wasm.sh # just one
cd www && python3 -m http.server 8080
```

For each 2.x release, `build-wasm.sh` builds the WASM module, the MCU ROM and
runtime, the default Caliptra ROM/FW images, a matching SoC manifest,
`defaults.json`, `build-info.json`, `error-codes.json`,
`mailbox-commands.json`, and these tables into `www/v<release>/`:

- `mailbox-layouts.json` and `mcu-mailbox-layouts.json`: each command's request
  layout, for the tests.
- `mailbox-responses.json` and `mcu-mailbox-responses.json`: each command's
  response layout, which the page decodes responses with.
- `otp-map.json`: the OTP partitions and fuses.
- `boot-statuses.json`: the statuses that the page can pause at.

For 1.0 and 1.1 it builds the WASM module, downloads and verifies the releases
in `firmware.json` (kept in `~/.cache/caliptra-wasm/releases`) and writes the
same tables, except the MCU's and the OTP map. It then builds the test CA into
`www/ca/` and finishes by writing `www/versions.json`.

To build MCU firmware, `build-wasm.sh` keeps a clone of the pinned
caliptra-mcu-sw repository per release in `~/.cache/caliptra-wasm/caliptra-mcu-sw-<release>`
(override the parent with `MCU_SW_CACHE_DIR`), checked out at the pinned rev
on every build. To use your own checkout instead (e.g. while working on
caliptra-mcu-sw), set `MCU_SW_DIR_2_1=/path/to/caliptra-mcu-sw` (or `MCU_SW_DIR`
when building one release). The build fails if that checkout is not at the
pinned rev, unless you also set `ALLOW_MCU_SW_MISMATCH=1`.

## Testing

Run `./precheckin.sh` (fmt and clippy for every release and the test CA)
before sending changes. After `./build-wasm.sh`:

```sh
# The test CA on its own. With OpenSSL 3.5 or later installed this also
# checks that OpenSSL accepts what the CA issues and the CA accepts OpenSSL's
# requests, for both algorithms.
(cd ca && cargo test)

# Native: boot both emulators from a release's default assets and keep
# running 40M cycles past the boot milestones. Also runs each release's
# provisioning flows against the test CA: the IDevID CSR at boot, the
# certificate, the mailbox commands and the certificate chain.
(cd versions/2.2 && cargo test --release)
(cd versions/2.1 && cargo test --release)
(cd versions/2.0 && cargo test --release)
(cd versions/1.1 && cargo test --release)
(cd versions/1.0 && cargo test --release)
# Boot every 1.x ROM release with every firmware release:
(cd versions/1.0 && cargo test --release -- --ignored --nocapture)

# The emulator page's mailbox commands: the menu has every command each
# release's firmware defines, each form matches the firmware's request struct,
# and a few commands work on the default firmware, in the ROM and through the MCU
# mailbox. It also checks how the page decodes responses, the key vault, the
# fuse registers and OTP memory, and that the emulator stops at the statuses the
# page can pause at. Runs in Node.
# After moving a pin, a failure here lists the forms to add or change; run it
# once with --rom-sweep, which also looks for commands the ROM has gained.
node tests/mailbox-commands-test.mjs   # or --release 2.1, --layouts-only

# Browser: serve www/, open the page in headless Firefox, and for every built
# release press Run in each mode it has, wait for the boot milestones
# (Caliptra RT ready; in subsystem mode also the MCU runtime main loop), then
# keep running 20 s more, failing on any fatal error or MCU halt. It then boots
# again, pausing at a few statuses, and once more without firmware, which it
# loads from the page. For 1.1 it
# also boots the oldest ROM and firmware releases through the pickers. Needs
# Node 22+ and Firefox; no npm packages.
node tests/browser/boot-test.mjs   # or --release 2.0, --mode mcu, --out DIR

# Browser: the Test CA page (issue, log, revoke, verify), then for every
# release each identity's provisioning flow by both methods from the
# Provisioning section, a request sent to the CA page and its certificate sent
# back, and the public key and TBS method in Caliptra + MCU mode.
node tests/browser/provisioning-test.mjs   # or --release 2.1, --out DIR

# Browser: the PK hash calculator and the Debug unlock page, with WebCrypto
# and the clipboard API removed, as on a plain-HTTP origin other than
# localhost. The hashes, P-384 keys and signatures are checked against
# Node's crypto. The production token is built only if the ML-DSA library
# loads from esm.sh.
node tests/browser/calculators-test.mjs   # or --out DIR

# Browser: the Integration tests page. Needs the bundle that
# tools/build-test-bundle.sh writes to www/tests/main/, so CI does not run it.
node tests/browser/integration-tests-test.mjs   # or --out DIR
TEST_SITE_DIR=/tmp/site node tests/browser/integration-tests-test.mjs   # a site built with SITE_DIR

# The scripts that publish such a site and link to it: which files they take
# from a site that another job built, the gcloud command and address of an
# upload, the links for a JUnit report, and the deployment request.
tests/test-site-tools-test.py
```

The **Integration test site** workflow (`.github/workflows/test-site.yml`)
tests `actions/build-test-site`. Start it from the Actions tab with a
caliptra-sw `repository` and `ref`. It builds the directory, runs the AES-GCM
and boot tests in Node, runs `tests/browser/integration-tests-test.mjs` on it,
and uploads it as an artifact.

CI runs the test CA's tests, the mailbox command test, the three browser
tests and the site tools test on every pull request and before each deploy.

## Benchmarks

Two benchmarks time a boot from the default images and print the emulation
speed in MHz (million emulated cycles per second): the Caliptra core until
its runtime takes mailbox commands, and Caliptra + MCU until the MCU runtime
reaches its main loop. Each then times 10M more cycles, the speed the page
runs at once booted.

```sh
# The WASM modules in www/, run in Node (V8), with no page around them.
node tests/bench/boot-bench.mjs   # or --release 2.0, --mode mcu, --runs N

# The same boots natively (2.x).
(cd versions/2.1 && cargo test --release bench_ -- --ignored --nocapture --test-threads 1)
```

The page itself shows its speed next to the cycle count while it runs.

## TODO

- [x] Caliptra 2.0 and 2.1.
- [x] Caliptra 1.1 and 1.0 hardware, with the 1.0–1.2 ROM and 1.0–1.3 runtime
  releases.
- [x] Caliptra 2.2 as a pre-release.
- [ ] Caliptra 2.2 from its released ROM and firmware, once upstream
  releases them.
- [x] **Provisioning flows**: the Test CA page and the Provisioning section (see
  [Provisioning](#provisioning)).
- [ ] **IDevID CSR at boot in Caliptra + MCU mode**: needs the
  caliptra-mcu-sw fork to hand the CSR to the page instead of writing it to a
  file (`download_idev_id_csr` in `emulator/caliptra`), and the MCU emulator
  booted in the manufacturing lifecycle state.
- [ ] **More to certify**: the FMC alias CSRs (`GET_FMC_ALIAS_*_CSR`) and the
  attested CSRs (`GET_ATTESTED_*_CSR`), whose EAT envelope the CA would need
  to verify.
- [x] **PK hash calculator and Debug unlock without WebCrypto**: both pages
  hash, sign and copy without `crypto.subtle` and `navigator.clipboard`, which
  exist only on `localhost` and HTTPS origins, so the site also works when it
  is served from another host name over plain HTTP.
- [ ] **1.x mailbox request forms for older runtimes**: the forms follow
  runtime 1.3's request layouts; a few commands may have had different
  layouts in earlier 1.x runtimes.

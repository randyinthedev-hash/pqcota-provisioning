English · [한국어](README.ko.md)

# cmd/: the provisioning entry points

The CLIs (Go binaries) of the provisioning stage. They **attach an approval signature** to a finalized plan, **generate an Ansible playbook** from that plan, and **persist the rollback basis**. They are sorted into four categories.

**Every command prints its version with `--version` (or `-version`) given alone**, for example `pqcota-provision v0.30.0 (go1.26.12 linux/amd64)`, and does nothing else. A build that is not a release says `not a release build`. The source commit is in the release manifest, not in this line. Given together with other arguments, `--version` is read like any other argument.

**The generator decides all of the playbook's content and order.** What the user does is run it with their own Ansible. There is no remote execution engine of our own.

## ① Generate: build a playbook from a finalized plan

### `pqcota-provision`

```
pqcota-provision [--level l1|l2|l3] [--rollback] [--dsn <postgres>] [--guide-dir <dir>] <plan.json>
```

| Argument · option | What it does |
|---|---|
| `<plan.json>` | a finalized plan (`FinalizedPlan`). **It is refused unless it is `PLAN_STATUS_FINALIZED`** |
| `--level l1` | **stage only**: as far as placing the module on the target |
| `--level l2` (default) | **through installation**. Module placement + config fragment placement |
| `--level l3` | **through activation and restart**. Lays out the plan's `activation` hooks (`pre`, `activate`, `deactivate`, `restart`) in their meaningful order |
| `--rollback` | the reverse playbook: removes the files forward placed |
| `--allow-incomplete` | **exits 0** even if the plan has blanks. The warnings still appear |
| `--allow-unverified-approvals` | **carries on** even with no key to check against. The default is to refuse |
| `--dsn <postgres>` | reads the before-findings from the history, **captures the before state** and persists it as an append-only record. For the format see [DSN](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.md#pqcota-hosts) |

| Environment variable | What it does |
|---|---|
| `PQCOTA_APPROVAL_KEYS` | comma-separated `<approver>=<base64 public key>`. Verifies each approval signature **with that approver's key**. It refuses if even one is off, and refuses if not a single approval was verified. **It also refuses if empty** |
| `PQCOTA_REQUIRE_APPROVAL` | `1` is accepted as it is. It now means the same as the default, so it changes nothing |

**It refuses when there is no key to check against.** An approval is where responsibility sits, and if any string can fill that place, the place is as good as empty. Before, it warned and let it through, and closing it happened only in deployments that had separately set `PQCOTA_REQUIRE_APPROVAL=1`, which left approval integrity as "a means you could close" while the default path stayed open.

To skip approval verification, you have to **write `--allow-unverified-approvals` on the command line, and there is no other means.** If an environment variable could open it too, what was verified would be hidden in shell settings, and from the log alone you could not tell whether this output stood on verified approvals. Even when it is opened, "not verified" still comes out. It is passing through, not having verified.

The signature is attached by [`pqcota-approve`](#pqcota-approve), and the key pair comes from [`pqcota-keygen`](https://github.com/randyinthedev-hash/pqcota-common/blob/main/cmd/README.md#pqcota-keygen) in `pqcota-common`. [The example runner](../examples/provisioning/README.md) walks exactly that path.

**`--level` is the default for actions the plan does not speak to.** The delegation level is a **per-asset attribute** the contract defines ("payment server = L2, stateless worker = L3"), so when an action states `automation_level` it is followed. That value is covered by the approval signature, so overriding it with a global flag would put the delegation level the approver signed and the level actually run out of step.

The playbook goes to stdout. Take it with `> provision.yml`.

**A plan with blanks does not end in success.** The output is still produced, but the exit status is **3**. The product goes out to stdout first and the warnings go out later to stderr, so if the exit status were 0 too, in automation that does not collect stderr **an incomplete playbook would remain as a normal output.** The reason it is not blocked is that filling it in by hand is a legitimate path. When you are passing over it knowingly, write `--allow-incomplete`.

| Exit status | Meaning |
|---|---|
| `0` | the output came out and there are no blanks. With `--dsn`, it looks up each action's snapshot reference in the history and leaves it on the record (`pqcota-records` shows it as a `snapshot:` line) |
| `1` | **refused**: this plan is not grounds for execution (not finalized, no approval, no action, approval cannot be verified, approval verification failed), or an action based only on source evidence has a reference that does not resolve (see below). Not a single line of playbook comes out, and no record is written |
| `1` | also exit 1: the database connection, lookup or record write failed after the playbook was printed, so the playbook is already out |
| `3` | **incomplete**: the output came out but has blanks. The config fragment that is placed does not turn on a group for the target, or specifies no provider registration, or belongs to a JCA config-only action (see below), an activation hook or the traceability evidence is empty, or **the shape of a snapshot reference is wrong** (caught even without `--dsn`), or **it was looked up with `--dsn` and is not in the history, or the snapshot found does not contain that finding**, or a `pqcota-snapshot-content/v1` content reference matches snapshots with different content (see below), or a source evidence reference on an action that also has runtime evidence did not resolve. Which one it is, is written by name on stderr |
| `2` | the usage is wrong |

**The warnings about the config fragment read the fragment that is placed** (from v0.29.1). When an action carries its own `config_artifact`, that text is judged, not the one the tool would have generated. An action at L1 places no fragment, so it gets none of these warnings.

| In the plan's own fragment | OpenSSL | JCA (`java.security`) |
|---|---|---|
| The group line names a PQC group for the target | no warning | the line is not judged (see below) |
| The group line is commented out, or names no such group | incomplete | the line is not judged |
| There is no group line | incomplete: before OpenSSL 3.5 a provider's group is offered only when `Groups` names it, and the plan does not say the version | the line is not judged |
| The action is config-only | judged by the rows above | incomplete, whatever the fragment says: it cannot turn on a hybrid group |
| No active `security.provider.<n>` line, or a placeholder class | not applicable | incomplete (provider injection) |
| A slot that ends up empty (the last value of a slot counts) | not applicable | incomplete (provider injection): the JDK stops reading its provider list at an empty slot, so nothing from that slot on is registered. The lowest such slot is named |
| An active `security.provider.<n>` line | not applicable | a notice naming the slots the JDK reads; it does not change the exit status |

**JCA groups are not set in `java.security`** (judged this way from v0.30.0). The JDK's own TLS and Bouncy Castle's (BCJSSE) take `jdk.tls.namedGroups` from a system property only, so the fragments the tool generates no longer contain that line, and a line in the plan's own fragment changes no verdict.

- **Config-only exits 3.** The fragment the tool generates holds comments only. If the node's TLS already offers a hybrid group by default, drop the action; otherwise plan a JDK upgrade or a proxy. Do not add the property as a JVM option to get the group: a JDK that does not have it then offers fewer groups, or fails to start TLS. Whether you may change JVM options does not affect the exit status, and the tool writes no option file.
- **For a provider injection, exit 0 means that the registration requirements visible in the plan are met**: there is a registration line, with a class name and no empty slot, and the target is not unclear. It does not mean that the provider is registered on the node, or that TLS changes. A notice on stderr says so. The groups that the JDK's own TLS offers stay as they are; only a TLS provider that takes its place, such as BCJSSE, brings its own. Offering a hybrid group is also not the same as negotiating one: check the connections.
- **BCJSSE needs the Bouncy Castle provider (BC).** When the fragment specifies BCJSSE but not BC, a notice asks you to check whether the target JVM already registers BC. The tool cannot know that, so the exit status stays as it is. In our measurements (Bouncy Castle 1.85, Temurin 8 to 25), BCJSSE without BC left the default TLS on the JDK's own (SunJSSE), and the application saw no error. The notice is not given when the fragment also specifies the FIPS provider (BCFIPS). We have not measured that combination, `fips:BCFIPS` included, so the absence of the notice does not show that it works.
- **Slot 2 without the JAR.** If the JVM cannot find the class registered in slot 2, nothing fills that slot. With the default provider list of the Temurin builds we measured from 17 on (17.0.19, 21.0.13, 24.0.2, 25.0.5), no provider was left to generate RSA keys. Put the JAR on the class path before the fragment takes effect.

In an OpenSSL list, `-name` removes a group named before it and `DEFAULT` counts as naming X25519MLKEM768, applied in order, so `DEFAULT:-X25519MLKEM768` is incomplete. A list written with commas is incomplete too, because OpenSSL ignores the whole line.

The tool reads the lines, not how the file is loaded: it does not check that the `openssl.cnf` sections refer to one another, or what an `.include` brings in.

`--rollback` goes through the same checks. Deleting files has nothing to do with the target algorithm, so that warning is not given, but not being able to undo the activation for lack of `deactivate` and `restart`, and having no basis to retrace what is being undone, are weighed the same as in the forward direction.

**An empty hook at `--level l3` is not invented.** If the plan has no `activate`, that task is not made and **what does not happen is announced on stderr** (for example, with no restart hook: "the new provider may never be loaded"). How to activate depends on how the app starts, which the tool cannot know.

**`--dsn` reads the history and writes the records under the organization named by `PQCOTA_ORG`** (the default organization when it is not set; with `PQCOTA_REQUIRE_ORG=1` an organization must be named). `pqcota-records` reads under the same variable.

**A snapshot reference by content names its fingerprint format** (from v0.29.0, two formats). `pqcota-snapshot-content/v2` finds the snapshot by the v2 fingerprint the history stores from v0.29.0 on; a snapshot stored earlier has no v2 value and is not found that way. `pqcota-snapshot-content/v1` finds it by the v1 fingerprint, which every snapshot has. v1 does not cover everything v2 does (for example the JCA version fields), so one v1 value can match two snapshots with different content. Then the reference is **not resolved**: stderr names the snapshots, and the exit status is 3. It is not resolved to the newest one, because that may be the other state. Refer by v2 or by snapshot id instead. Several snapshots with the same content, such as the one the first load after the upgrade adds, are not ambiguous; the newest one is used.

**What `--dsn` does is record, not apply.** It captures the state *before* the action (the modules with their versions, and the provider chain; the configuration itself is not captured), which becomes the basis for saying what to return to when you undo it later.

**A JCA deployment's provider chain is recorded only when it stands for the whole deployment.** When the action's finding is a deployment of several JVMs (v0.12.0) and its JVMs were observed with different chains, or some JVM's chain was not observed, or the result came from `pqcota-jvmscan --pid`, the before state keeps no provider chain. Generation goes on; the record's note says why (`before not captured: …`) and the summary counts it in `before not captured`. A deployment whose JVMs were all observed with one chain is recorded as before.

**Source evidence.** An action can point at source evidence stored by `pqcota-cbom-ingest --source-evidence` (`sourceEvidence`: the conversion,
the item, optionally one location, and the CBOM's hash). The references are looked up in the source evidence store of the same organization,
read-only, after the approvals are checked and before anything is printed.

- **An action based only on source evidence** (no `findingId`, no `evidenceSources`) is accepted only for `APP_RECONFIG` and `REBUILD`; any
  other kind changes the runtime and needs runtime evidence, so the plan is refused. Every reference of such an action must resolve. If one does
  not, or there is no `--dsn` to look it up with, the whole plan is refused (exit 1) **before the playbook is printed**: stdout stays empty and no
  record is written. Its record says the before state is not applicable rather than not captured.
- **An action that also has runtime evidence** is generated as usual. A source evidence reference that does not resolve leaves out the source
  locations that depend on it, writes the reason in the playbook comments and the record, and counts as incomplete (exit 3).
- Resolved references are written into the playbook as comments: the reported locations, for review. They come from the CBOM, so control
  characters are escaped; nothing is checked against the current source.

**Guides.** An action can name the guide its author chose (`guide`: id, revision, the sha256 of the guide's manifest and body, the
purpose and conditions the author confirmed, and which of the action's evidence it was chosen for). `--guide-dir` is a local catalog
with one directory per guide revision ([the pqcota catalog](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/guides/catalog/README.md)).
The manifest, the body and each example are compared with the plan by hash; nothing is fetched from a URL, and another revision is never
used instead. The evidence the guide was chosen for is looked up before anything is printed (runtime evidence needs `--dsn`).

- If the guide of an action based only on source evidence does not match, the whole plan is refused before the playbook is printed.
- For any other action the guide is left out, the reason (with the expected and the found hash) goes to stderr and the record, and the run
  counts as incomplete (exit 3). The config fragment is still generated.
- **The playbook says `approved guide` only when this run verified the approval signatures.** With `--allow-unverified-approvals` the same
  guide is written as "guide named in the plan (approval signatures NOT verified …)".

### Applying it

```bash
pqcota-provision --level l2 plan.json > provision.yml
ansible-playbook -i targets.ini -e pqcota_module_sha256_oqsprovider=<sha256> provision.yml
```

Use the same `targets.ini` you used for discovery ([`pqcota-hosts`](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.md#pqcota-hosts)).

**The tool does not supply the provider module.** The playbook copies `files/<module file>` on the controller to the target, so the user has to put that file there.

| Variable | What it does |
|---|---|
| `pqcota_module_src_<provider>` | the controller-local path of that module. If absent, `pqcota_module_src`, and if that is absent too, `files/<module file>` |
| `pqcota_module_sha256_<provider>` | **the integrity gate**: after placement it measures the sha256 on the target and stops if it differs. If absent, `pqcota_module_sha256`, and if both are absent the check is skipped |

`<provider>` is the plan's `providerChoice` with **everything except alphanumerics replaced by `_`** (`acme-pqc` → `acme_pqc`), because that is Ansible's variable naming rule. If you give it with the hyphen kept, **the variable is not recognized and the check is skipped without any error.**

The hash is measured **on the target after the copy.** It measures the file actually placed on the node, not the original on the controller, so transfer corruption and path mistakes are caught as well. On a mismatch it stops on that node.

We recommend giving the sha256. This plants native code that will run cryptographic operations on the target, so you need **a way to pin what you planted.** If you do not give it, it is not an error: **the check task is skipped entirely.**

### Undoing it

```bash
pqcota-provision --level l2 --rollback plan.json > provision-rollback.yml
ansible-playbook -i targets.ini provision-rollback.yml
```

Applying adds files and leaves the originals untouched; undoing removes only the files this plan staged, and at L3 the `deactivate` hook also undoes the activation. An earlier pqcota version at the same path is not brought back.

## ② Approve: attach a signature to a plan

### `pqcota-approve`

```
pqcota-approve --approver <id> [--dsn <postgres>] [--guide-dir <dir>] <plan.json>
pqcota-approve --review [--dsn <postgres>] [--guide-dir <dir>] <plan.json>
```

| Argument · option | What it does |
|---|---|
| `--approver <id>` | the approver id. **`:` cannot be used**: it is the separator in the signature string |
| `--dsn <postgres>` | the source evidence store and the history, read-only. **Required when an action is based only on source evidence, or when a guide was chosen for some evidence**: those references are looked up before signing, and the plan is not signed if one does not resolve. Otherwise it is not needed |
| `--guide-dir <dir>` | the local guide catalog. **Required when the plan names a guide**: every guide is compared by hash before signing, and the plan is not signed if one does not match |
| `--review` | does not sign. Prints what would be approved — each action's evidence, the guide with its title and verified hashes, the purpose and conditions the author confirmed, what the guide was chosen for, its observation limits — followed by **the full text of each verified guide body**. Exit 0 means the plan could be signed. When signing, the same summary (without the body text) goes to stderr |
| `env PQCOTA_APPROVAL_KEY` | a base64 ed25519 **private key**, as produced by [`pqcota-keygen`](https://github.com/randyinthedev-hash/pqcota-common/blob/main/cmd/README.md#pqcota-keygen) |

The signed plan goes to stdout. The signature string has the form `<approver>:ed25519:<base64>`, and it covers **the whole plan except the approval signatures themselves**.

**The first approval finalizes the plan.** A plan whose judgement is done arrives with `status=IN_REVIEW` and the approval field and finalization time empty. This command raises the status to `FINALIZED`, stamps `finalized_at`, and signs **after** that. The signature covers both, so if the order were changed the signature just made would break. From the second approval on, it changes nothing and only adds a signature.

| State it arrives in | What it does |
|---|---|
| `IN_REVIEW` | approvals and the finalization time **must be absent.** If present it is refused as corruption. There must be actions, and each action needs a target node and a kind. If it passes, it raises to `FINALIZED`, stamps the time and signs |
| `FINALIZED` | approvals and the finalization time **must both be present.** If either is missing it is refused as corruption. The action structure is checked the same way as for `IN_REVIEW`. If complete, it only adds a signature |
| `DRAFT` · `UNSPECIFIED` | refused |

When it refuses, nothing goes to stdout. The exit status is `1` (refused) or `2` (usage).

**The approver id goes inside the signature** so that verification checks only with that person's key. If the keys were taken as a list, a signature that passed with any key could arrive under any name, and the signature would answer only as far as "someone approved".

**If you edit the plan after signing, the approval becomes invalid.** That is the point. The approver answers for the content of the actions, not for the name of the plan.

```bash
pqcota-keygen                                     # the approver's key pair
PQCOTA_APPROVAL_KEY=<priv> pqcota-approve --approver reviewer-1 plan.json > plan.signed.json
PQCOTA_APPROVAL_KEYS=reviewer-1=<pub> pqcota-provision --level l2 plan.signed.json > provision.yml
```

## ③ Query: read the rollback basis

### `pqcota-records`

```
pqcota-records [node]
pqcota-records -init-schema
```

| Argument | What it does |
|---|---|
| `[node]` | only that node. If omitted, all of them |
| `-init-schema` | creates the provisioning-record table in one transaction and exits. It takes no node. Run it as the schema owner before the first `pqcota-provision --dsn`, and again after every upgrade ([setting up the database](https://github.com/randyinthedev-hash/pqcota-inventory/blob/main/cmd/README.md#setting-up-the-database)) |

`env PQCOTA_DSN` is required: it reads the store that `pqcota-provision --dsn` wrote. It lists the id, status, affected apps, the modules captured before the change and the snapshot references. **It is read-only and changes no state.** It does not create the table: if the table is missing it points to `-init-schema` and stops with status 1, and it runs with an account that can only read.

## ④ Where the input comes from: a finalized plan

**This repo does not create plans. It only reads them.** `FinalizedPlan` is a public contract (`plan.proto`), so you write it directly as JSON. Samples per action kind and runtime, with a description of the fields, are in [`examples/provisioning/plans/`](../examples/provisioning/plans/README.md). Pick the closest one and change `targetNodeId`, the paths and the provider to your own.

**`status` has to be `PLAN_STATUS_FINALIZED`**, or it is refused. It is the gate that prevents deploying a plan that has not been finalized.

The before-findings and `app_keys` it reads when you give `--dsn` come from the history accumulated in the inventory (the same store `pqcota-inventory` reads). → [the pqcota-inventory cmd command map](https://github.com/randyinthedev-hash/pqcota-inventory/blob/main/cmd/README.md)

---

**When to use what**
- Take a plan and make the artifacts to apply → **①**. `--level` decides how far to go.
- Undo after an action → **①**, the same plan with `--rollback`.
- Attach an approval signature to a plan → **②**. Do it **after** the plan is completely fixed.
- What was staged, and with which before → **③**.

> The logic lives in `pkg/provisioning/` (the plan gate, the taxonomy → config generator, `GenerateProvisioningPlaybook`, `CaptureState`, and `RecordStore` Mem/Pg), and these commands are thin entry points that assemble it.

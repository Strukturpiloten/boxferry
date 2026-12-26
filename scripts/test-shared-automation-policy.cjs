// Read-only contract tests using the existing integrity-pinned native Renovate modules.
(async () => {
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const [runtimeArg, rootArg, selectedArg, supplierArg] = process.argv.slice(2);
  assert.ok(supplierArg === undefined || supplierArg === "--expect-dedicated-cargo");
  const os = require("node:os");
  const path = require("node:path");
  const runtime = path.resolve(runtimeArg);
  const root = path.resolve(rootArg);
  const parent = fs.realpathSync(os.tmpdir());
  const scratch = fs.mkdtempSync(path.join(parent, "boxferry-native-policy-"));
  try {
    process.chdir(scratch);
    fs.mkdirSync(path.join(scratch, "tmp"));
    for (const key of Object.keys(process.env)) {
      if (key.startsWith("GIT_") || key === "LOG_FILE" || key === "RENOVATE_LOG_FILE")
        delete process.env[key];
    }
    Object.assign(process.env, {
      TMPDIR: path.join(scratch, "tmp"),
      XDG_CACHE_HOME: path.join(scratch, "cache"),
      RENOVATE_BASE_DIR: scratch,
      RENOVATE_CACHE_DIR: path.join(scratch, "cache"),
      GIT_CEILING_DIRECTORIES: scratch,
      GIT_TERMINAL_PROMPT: "0",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: os.devNull,
      GIT_CONFIG_SYSTEM: os.devNull,
      GIT_CONFIG_COUNT: "0",
      GIT_OPTIONAL_LOCKS: "0",
      GIT_NO_REPLACE_OBJECTS: "1",
      GIT_NO_LAZY_FETCH: "1",
    });
    // Configure before logger/native initialization; direct entry is self-contained.
    const base = runtime + "/dist/";
    require(base + "config/global.js").GlobalConfig.set({
      localDir: scratch,
      baseDir: scratch,
      cacheDir: path.join(scratch, "cache"),
      presetCachePersistence: false,
    });
    const pin = JSON.parse(fs.readFileSync(root + "/.github/automation.json", "utf8")).revision;
    const selected = selectedArg
      ? path.resolve(selectedArg)
      : path.join(root, "target/boxferry-automation", pin, "renovate-presets");
    const refs = JSON.parse(fs.readFileSync(root + "/.github/renovate.json", "utf8")).extends;
    const cache = require(base + "util/cache/memory/index.js");
    cache.init();
    for (const name of ["common", "rust"]) {
      const ref = `github>Strukturpiloten/boxferry//renovate-presets/${name}#${pin}`;
      assert.ok(refs.includes(ref), "exact selected preset ref");
      cache.set(
        "preset:" + ref,
        JSON.parse(fs.readFileSync(path.join(selected, name + ".json"), "utf8")),
      );
    }
    await require(base + "logger/index.js").init();
    const { resolveConfigPresets } = require(base + "config/presets/index.js");
    const { applyPackageRules } = require(base + "util/package-rules/index.js");
    const { getConfig } = require(base + "config/defaults.js");
    const { mergeChildConfig } = require(base + "config/utils.js");
    const { massageConfig } = require(base + "config/massage.js");
    const { flattenUpdates } = require(base + "workers/repository/updates/flatten.js");
    // Native preset loading canonicalizes zero durations to null, not a duration string.
    const noReleaseAge = massageConfig({ minimumReleaseAge: "0 days" }).minimumReleaseAge;
    assert.equal(noReleaseAge, null, "native zero-age canonical representation");
    const local = JSON.parse(fs.readFileSync(root + "/.github/renovate.json", "utf8"));
    const admissionDescription =
      "Require explicit security review for the DockerLens application admission pin";
    const admissionPaths = [
      ".github/workflows/reviewed-application-validation.yml",
      ".github/workflows/reviewed-docker-consumer-validation.yml",
    ];
    const inventoryPath = ".github/workflows/shared-release-inventory.yml";
    const inventory = fs.readFileSync(path.join(root, inventoryPath), "utf8");
    const extractedInventory = await require(
      base + "modules/manager/github-actions/extract.js",
    ).extractPackageFile(inventory, inventoryPath, {});
    const checkout = extractedInventory.deps.filter((dep) => dep.depName === "actions/checkout");
    assert.equal(checkout.length, 1, "inventory checkout has one native owner");
    assert.equal(checkout[0].currentDigest, "3d3c42e5aac5ba805825da76410c181273ba90b1");
    assert.equal(checkout[0].currentValue, "v7.0.1");
    const ordinary = [
      [
        "inventory checkout",
        "github-actions",
        "github-tags",
        "actions/checkout",
        inventoryPath,
        "digest",
      ],
      [
        "App-token Action",
        "github-actions",
        "github-tags",
        "actions/create-github-app-token",
        ".github/actions/reviewed-docker-admission/action.yml",
        "digest",
      ],
      ["cargo major", "cargo", "crate", "serde", "Cargo.toml", "major"],
      ["cargo minor", "cargo", "crate", "serde", "Cargo.toml", "minor"],
      ["compiler", "rust-toolchain", "rust-version", "rust", "rust-toolchain.toml", "major"],
      ["runner", "regex", "github-runners", "ubuntu", ".github/workflows/ci.yml", "major"],
      [
        "Cargo tool",
        "custom.regex",
        "crate",
        "cargo-llvm-cov",
        ".devcontainer/Dockerfile",
        "major",
      ],
      ["Python tool", "pep621", "pypi", "ruff", "automation/pyproject.toml", "major"],
      [
        "standalone Node",
        "custom.regex",
        "node-version",
        "node",
        ".github/actions/shared-node/action.yml",
        "major",
      ],
      [
        "downloaded tool",
        "regex",
        "github-release-attachments",
        "kjanat/actionlint",
        "automation/tool-artifacts.json",
        "major",
      ],
      [
        "release emulator tag",
        "custom.regex",
        "docker",
        "docker.io/tonistiigi/binfmt",
        "scripts/lib/release-emulator.sh",
        "major",
      ],
      [
        "release emulator digest",
        "custom.regex",
        "docker",
        "docker.io/tonistiigi/binfmt",
        "scripts/lib/release-emulator.sh",
        "digest",
      ],
    ];
    const dependency = (manager, datasource, packageName, packageFile, updateType) => ({
      manager,
      datasource,
      packageName,
      depName: packageName,
      packageFile,
      updateType,
    });
    async function checkActualPolicy(candidate) {
      // Native preset resolution consumes the actual local configuration and its exact refs.
      // It does not grant authority from a hand-built projection or description metadata.
      const { config } = await resolveConfigPresets(candidate);
      assert.equal(config.rebaseWhen, "auto", "actual native resolved rebaseWhen");
      // Extract both managers from actual held-preset/local definitions, then apply
      // effective rules to the combined rows: extraction alone cannot prove ownership.
      const inventoryRows = extractedInventory.deps.map((dep) => ({
        ...dep,
        manager: "github-actions",
        packageName: dep.depName,
        packageFile: inventoryPath,
        updateType: "digest",
      }));
      for (const manager of config.customManagers || []) {
        if (manager.datasourceTemplate !== "github-runners") continue;
        assert.ok(
          manager.managerFilePatterns.some((pattern) =>
            new RegExp(pattern.slice(1, -1)).test(inventoryPath),
          ),
        );
        const extracted = require(
          base + "modules/manager/custom/regex/index.js",
        ).extractPackageFile(inventory, inventoryPath, manager);
        for (const dep of extracted?.deps || [])
          inventoryRows.push({
            ...dep,
            manager: "custom.regex",
            packageName: dep.depName,
            packageFile: inventoryPath,
            updateType: "major",
          });
      }
      const runners = inventoryRows.filter((dep) => dep.datasource === "github-runners");
      assert.equal(runners.length, 2, "inventory has both actual runner extraction rows");
      assert.deepEqual(runners.map((dep) => dep.manager).sort(), [
        "custom.regex",
        "github-actions",
      ]);
      const effectiveRunners = await Promise.all(
        runners.map((dep) => applyPackageRules({ ...config, ...dep })),
      );
      const active = effectiveRunners.filter((dep) => dep.enabled !== false);
      assert.equal(active.length, 1, "inventory has one enabled runner updater");
      assert.equal(active[0].manager, "github-actions", "inventory native runner owner");
      assert.equal(active[0].depName, "ubuntu");
      assert.equal(active[0].currentValue, "26.04");
      assert.equal(active[0].groupName, "GitHub-hosted runners");
      assert.equal(active[0].minimumReleaseAge, "3 days");
      assert.equal(active[0].minimumReleaseAgeBehaviour, "timestamp-optional");
      assert.equal(active[0].automerge, true);
      assert.equal(active[0].dependencyDashboardApproval, false);
      const legacy = runners.find((dep) => dep.manager === "custom.regex");
      const otherFile = await applyPackageRules({
        ...config,
        ...legacy,
        packageFile: ".github/workflows/ci.yml",
      });
      assert.notEqual(otherFile.enabled, false, "other runner definitions keep their owner");
      const effectiveCheckout = await applyPackageRules({
        ...config,
        ...inventoryRows.find((dep) => dep.depName === "actions/checkout"),
      });
      assert.notEqual(effectiveCheckout.enabled, false, "checkout digest updater remains enabled");
      assert.equal(effectiveCheckout.pinDigests, true);
      assert.equal(effectiveCheckout.groupName, "GitHub Actions");
      assert.equal(effectiveCheckout.minimumReleaseAge, "3 days");
      const dockerWorker = ".github/workflows/reviewed-docker-consumer-worker.yml";
      const workerSource = fs.readFileSync(path.join(root, dockerWorker), "utf8");
      const actualWorker = await require(
        base + "modules/manager/github-actions/index.js",
      ).extractPackageFile(workerSource, dockerWorker, {});
      const workerRunner = actualWorker.deps.filter((dep) => dep.datasource === "github-runners");
      assert.equal(workerRunner.length, 1, "reviewed Docker has one qualified host runner");
      assert.equal(workerRunner[0].currentValue, "24.04");
      for (const manager of ["github-actions", "custom.regex"]) {
        const held = await applyPackageRules({
          ...config,
          ...workerRunner[0],
          manager,
          packageName: workerRunner[0].depName,
          packageFile: dockerWorker,
          updateType: "major",
        });
        assert.equal(held.enabled, false, "both runner extractors preserve reviewed Docker");
        const unrelatedRunner = await applyPackageRules({
          ...config,
          ...workerRunner[0],
          manager,
          packageName: workerRunner[0].depName,
          packageFile: ".github/workflows/ci.yml",
          updateType: "major",
        });
        assert.notEqual(unrelatedRunner.enabled, false, "other Ubuntu runners stay tracked");
      }
      const workerCheckout = actualWorker.deps.find((dep) => dep.depName === "actions/checkout");
      const unrelatedPin = await applyPackageRules({
        ...config,
        ...workerCheckout,
        manager: "github-actions",
        packageName: workerCheckout.depName,
        packageFile: dockerWorker,
        updateType: "major",
      });
      assert.notEqual(unrelatedPin.enabled, false, "Docker worker Action pins stay tracked");

      for (const [label, ...fields] of ordinary) {
        const actual = await applyPackageRules({ ...config, ...dependency(...fields) });
        assert.equal(actual.automerge, true, label + " automerge");
        assert.equal(actual.dependencyDashboardApproval, false, label + " dashboard approval");
        assert.equal(actual.automergeType, "pr", label + " PR merge semantics");
        assert.equal(actual.platformAutomerge, false, label + " protected queue semantics");
        assert.notEqual(actual.enabled, false, label + " enabled");
        assert.equal(actual.minimumReleaseAge, "3 days", label + " ordinary age");
        if (label === "App-token Action" || label === "inventory checkout") {
          assert.equal(actual.pinDigests, true, label + " digest pinning");
          assert.equal(actual.groupName, "GitHub Actions", label + " native group");
        }
      }
      for (const [datasource, packageName] of [
        ["docker", "docker.io/library/node"],
        ["docker", "mcr.microsoft.com/devcontainers/rust"],
        ["crate", "cargo-deny"],
        ["crate", "cargo-semver-checks"],
        ["crate", "zizmor"],
      ]) {
        const actual = await applyPackageRules({
          ...config,
          ...dependency(
            "custom.regex",
            datasource,
            packageName,
            ".devcontainer/Dockerfile",
            "major",
          ),
        });
        assert.equal(actual.enabled, false, packageName + " deferred image definition");
        assert.equal(actual.dependencyDashboardApproval, false, "no manual image approval route");
        assert.equal(actual.minimumReleaseAge, "3 days", "image age policy remains ordinary");
      }
      // Use Renovate's actual versionless package-file maintenance proposal. It has no
      // serde/crate publication identity; introduced graph versions are checked by Required CI.
      // Commit-message discovery is irrelevant to this policy fixture and requires an actual
      // initialized repository; select its explicit native disabled mode instead of Git I/O.
      const maintenance = await flattenUpdates(
        mergeChildConfig(getConfig(), { ...config, semanticCommits: "disabled" }),
        {
          cargo: [{ packageFile: "Cargo.toml", deps: [], lockFiles: ["Cargo.lock"] }],
        },
      );
      assert.equal(maintenance.length, 1, "one native maintenance proposal");
      const [lock] = maintenance;
      assert.equal(lock.updateType, "lockFileMaintenance");
      assert.equal(lock.isLockFileMaintenance, true);
      for (const field of ["depName", "packageName", "datasource", "currentVersion", "newVersion"])
        assert.equal(lock[field], undefined, "versionless maintenance " + field);
      assert.equal(lock.automerge, true, "lock maintenance automerge");
      assert.equal(lock.dependencyDashboardApproval, false, "lock maintenance approval");
      assert.equal(lock.automergeType, "pr", "lock maintenance PR merge semantics");
      assert.equal(lock.platformAutomerge, false, "lock maintenance protected queue semantics");
      assert.equal(lock.minimumReleaseAge, noReleaseAge, "versionless lock maintenance age");
      for (const [packageName, age] of [
        ["compose-lens", noReleaseAge],
        ["compose-lens-lookalike", "3 days"],
        ["serde", "3 days"],
      ]) {
        const actual = await applyPackageRules({
          ...config,
          ...dependency("cargo", "crate", packageName, "Cargo.toml", "minor"),
        });
        assert.equal(actual.automerge, true, packageName + " Cargo automerge");
        assert.equal(actual.dependencyDashboardApproval, false, packageName + " Cargo approval");
        assert.equal(actual.minimumReleaseAge, age, packageName + " exact first-party age");
      }
      for (const packageName of ["Strukturpiloten/compose-lens", "Strukturpiloten/quadlet-lens"]) {
        const actual = await applyPackageRules({
          ...config,
          ...dependency(
            "custom.regex",
            "github-tags",
            packageName,
            "fixtures/conformance/migration-readiness/tiers.toml",
            "digest",
          ),
        });
        assert.equal(actual.automerge, true, packageName + " native conformance automerge");
        assert.equal(
          actual.dependencyDashboardApproval,
          false,
          packageName + " native conformance approval",
        );
        assert.equal(actual.groupName, "Native Lens conformance", packageName + " native group");
      }
      for (const packageName of [
        "Strukturpiloten/boxferry",
        "Strukturpiloten/boxferry-lookalike",
      ]) {
        const actual = await applyPackageRules({
          ...config,
          ...dependency("regex", "github-digest", packageName, ".github/automation.json", "digest"),
        });
        assert.equal(
          actual.minimumReleaseAge,
          packageName === "Strukturpiloten/boxferry" ? noReleaseAge : "3 days",
          "exact first-party source age",
        );
      }
      for (const fields of [
        [
          "regex",
          "github-release-attachments",
          "docker/compose",
          "scripts/lib/compose-provider.sh",
        ],
        ["regex", "docker", "quay.io/libpod/alpine", "fixtures/conformance/podman-live/matrix.tsv"],
        ["regex", "docker", "example/image", "fixtures/conformance/forgejo-application/images.tsv"],
      ]) {
        const actual = await applyPackageRules({ ...config, ...dependency(...fields, "major") });
        assert.equal(actual.enabled, false, "fixed target remains disabled");
        assert.equal(actual.dependencyDashboardApproval, false, "fixed target has no manual route");
      }
      const admissionRules = candidate.packageRules.filter(
        (rule) => rule.description === admissionDescription,
      );
      assert.equal(admissionRules.length, 1, "one privileged admission rule");
      assert.deepEqual(
        admissionRules[0].matchFileNames,
        admissionPaths,
        "both admission consumers",
      );
      for (const path of admissionPaths) {
        const actual = await applyPackageRules({
          ...config,
          ...dependency("regex", "github-digest", "Strukturpiloten/docker-lens", path, "digest"),
        });
        assert.equal(actual.automerge, false, "privileged admission automerge");
        assert.equal(actual.dependencyDashboardApproval, true, "privileged admission approval");
      }
    }
    await checkActualPolicy(local);

    // Rehearse the pair in memory until the reviewed routing is deployed.
    const maintenanceType = ["lockFileMaintenance"];
    const fallback = {
      matchUpdateTypes: maintenanceType,
      branchTopic: "{{{manager}}}-lock-file-maintenance",
    };
    const cargo = {
      matchManagers: ["cargo"],
      matchUpdateTypes: maintenanceType,
      branchTopic: "cargo-lock-file-maintenance",
    };
    const routing = [fallback, cargo];
    const isRouting = (rule) =>
      routing.some((expected) => rule.branchTopic === expected.branchTopic);
    const installed = local.packageRules.filter(isRouting);
    const baseline = local.packageRules.filter((rule) => !isRouting(rule));
    if (installed.length || supplierArg === "--expect-dedicated-cargo") {
      assert.equal(installed.length, routing.length, "one installed routing pair");
      assert.deepEqual(
        local.packageRules.slice(0, routing.length).map(({ description, ...rule }) => rule),
        routing,
        "the fallback and Cargo override start the package rules in order",
      );
    }

    const packageFile = "automation/pyproject.toml";
    fs.mkdirSync("automation");
    for (const file of [packageFile, "automation/uv.lock"]) {
      fs.copyFileSync(path.join(root, file), file);
    }
    const cargoLock = "Cargo.lock";
    const npmLocks = ["automation/devcontainer/package-lock.json", "package-lock.json"];
    const update = {
      depName: "serde",
      packageName: "serde",
      datasource: "crate",
      currentValue: "1.0.0",
      currentVersion: "1.0.0",
      updates: [{ updateType: "minor", newValue: "1.1.0", newVersion: "1.1.0" }],
    };
    const { getManagerConfig } = require(base + "config/index.js");
    const { getManagerPackageFiles } = require(
      base + "workers/repository/extract/manager-files.js",
    );
    const { branchifyUpgrades } = require(base + "workers/repository/updates/branchify.js");
    async function plan(packageRules) {
      const { config } = await resolveConfigPresets(structuredClone({ ...local, packageRules }));
      const effective = mergeChildConfig(getConfig(), {
        ...config,
        baseBranch: "main",
        defaultBranch: "main",
        repoIsOnboarded: true,
        semanticCommits: "disabled",
        errors: [],
        warnings: [],
        remediations: {
          [cargoLock]: [
            {
              depName: "memchr",
              packageName: "memchr",
              datasource: "crate",
              currentVersion: "1.0.0",
              newVersion: "1.0.1",
              updateType: "patch",
            },
          ],
        },
      });
      const files = {
        cargo: [
          { packageFile: "Cargo.toml", lockFiles: [cargoLock], deps: [structuredClone(update)] },
        ],
        npm: npmLocks.map((lock) => ({
          packageFile: lock.replace("package-lock.json", "package.json"),
          lockFiles: [lock],
          deps: [],
        })),
      };
      // The real uv manifest is detected by Poetry as well as PEP 621.
      for (const manager of ["pep621", "poetry"]) {
        const managerConfig = getManagerConfig(effective, manager);
        files[manager] = await getManagerPackageFiles({
          ...managerConfig,
          fileList: [packageFile],
        });
        assert.equal(files[manager].length, 1, manager);
        for (const dep of files[manager][0].deps) dep.updates = [];
      }
      return branchifyUpgrades(effective, files);
    }

    const before = await plan(baseline);
    const after = await plan(installed.length ? local.packageRules : [...routing, ...baseline]);
    const cargoOnly = await plan([cargo, ...baseline]);
    const incomplete = await plan([
      cargo,
      {
        matchManagers: ["npm"],
        matchUpdateTypes: maintenanceType,
        branchTopic: "npm-lock-file-maintenance",
      },
      ...baseline,
    ]);
    const mixed = "renovate/lock-file-maintenance";
    const python = mixed + "-python-automation";
    const cargoTopic = "renovate/" + cargo.branchTopic;
    const npmTopic = "renovate/npm-lock-file-maintenance";
    const poetryTopic = "renovate/poetry-lock-file-maintenance";
    const maintenanceBranches = ({ branches }) =>
      branches.filter((branch) => branch.isLockFileMaintenance);
    function maintenancePlan(result) {
      const branches = maintenanceBranches(result);
      const topics = Object.fromEntries(
        branches.map(({ branchName, upgrades }) => [
          branchName,
          {
            managers: [...new Set(upgrades.map((upgrade) => upgrade.manager))].sort(),
            lockFiles: [...new Set(upgrades.flatMap((upgrade) => upgrade.lockFiles ?? []))].sort(),
          },
        ]),
      );
      assert.equal(Object.keys(topics).length, branches.length, "one plan per maintenance topic");
      return topics;
    }

    const baselinePlan = maintenancePlan(before);
    const plansPoetry = baselinePlan[mixed]?.managers.includes("poetry") ?? false;
    const version = require(runtime + "/package.json").version;
    // The pinned runtime plans lockless Poetry. 45.47.1 skips it at planning.
    const expectedPoetry = { "44.139.0": true, "45.47.1": false };
    if (Object.hasOwn(expectedPoetry, version)) {
      assert.equal(plansPoetry, expectedPoetry[version], "lockless Poetry baseline for " + version);
    }
    const cargoPlan = { managers: ["cargo"], lockFiles: [cargoLock] };
    const npmPlan = { managers: ["npm"], lockFiles: npmLocks };
    const poetryPlan = { managers: ["poetry"], lockFiles: [] };
    const pythonPlan = { managers: ["pep621"], lockFiles: ["automation/uv.lock"] };
    const npmManagers = plansPoetry ? ["npm", "poetry"] : ["npm"];
    const mixedManagers = ["cargo", ...npmManagers];
    assert.deepEqual(baselinePlan, {
      [mixed]: { managers: mixedManagers, lockFiles: [cargoLock, ...npmLocks] },
      [python]: pythonPlan,
    });
    assert.deepEqual(maintenancePlan(cargoOnly), {
      [cargoTopic]: cargoPlan,
      [mixed]: { ...npmPlan, managers: npmManagers },
      [python]: pythonPlan,
    });
    assert.ok(cargoOnly.branchList.includes(mixed), "Cargo alone leaves npm on the old topic");
    const dedicated = { [cargoTopic]: cargoPlan, [npmTopic]: npmPlan, [python]: pythonPlan };
    assert.deepEqual(maintenancePlan(incomplete), {
      ...dedicated,
      ...(plansPoetry ? { [mixed]: poetryPlan } : {}),
    });
    assert.equal(incomplete.branchList.includes(mixed), plansPoetry);
    assert.deepEqual(maintenancePlan(after), {
      ...dedicated,
      ...(plansPoetry ? { [poetryTopic]: poetryPlan } : {}),
    });
    assert.ok(!after.branchList.includes(mixed), "leave the retained mixed ref out of the plan");
    const originalWindow = before.branches.find((branch) => branch.branchName === mixed);
    const originalPython = before.branches.find((branch) => branch.branchName === python);
    for (const branch of maintenanceBranches(after)) {
      const original = branch.branchName === python ? originalPython : originalWindow;
      for (const field of [
        "schedule",
        "timezone",
        "groupName",
        "automerge",
        "automergeType",
        "platformAutomerge",
        "dependencyDashboardApproval",
        "minimumReleaseAge",
        "rebaseWhen",
      ]) {
        assert.deepEqual(branch[field], original[field], branch.branchName + " " + field);
      }
    }
    const ordinaryBranches = ({ branches }) =>
      branches.filter((branch) => !branch.isLockFileMaintenance);
    const ordinaryUpgrades = ordinaryBranches(after).flatMap((branch) => branch.upgrades);
    assert.ok(
      ordinaryUpgrades.some(
        (upgrade) => upgrade.depName === "serde" && !upgrade.isVulnerabilityAlert,
      ),
    );
    assert.ok(
      ordinaryUpgrades.some(
        (upgrade) => upgrade.isVulnerabilityAlert && upgrade.lockFile === cargoLock,
      ),
    );
    assert.deepEqual(ordinaryBranches(after), ordinaryBranches(before));
    console.log(
      `Renovate ${version} maintenance baseline: ${mixedManagers.join(", ")}. ` +
        "Routing and ordinary/security parity passed.",
    );
    const lateRebase = structuredClone(local);
    lateRebase.rebaseWhen = "behind-base-branch";
    await assert.rejects(() => checkActualPolicy(lateRebase), /rebaseWhen/);
    for (const override of [{ pinDigests: false }, { groupName: "unreviewed group" }]) {
      const changed = structuredClone(local);
      changed.packageRules.push({
        matchManagers: ["github-actions"],
        matchPackageNames: ["actions/create-github-app-token"],
        matchUpdateTypes: ["digest"],
        ...override,
      });
      await assert.rejects(() => checkActualPolicy(changed), /App-token Action/);
    }
    for (const override of [
      { automerge: false },
      { dependencyDashboardApproval: true },
      { automergeType: "branch" },
      { platformAutomerge: true },
    ]) {
      const changed = structuredClone(local);
      changed.packageRules.push({
        matchManagers: ["cargo"],
        matchDatasources: ["crate"],
        matchPackageNames: ["serde"],
        matchUpdateTypes: ["major"],
        ...override,
      });
      await assert.rejects(() => checkActualPolicy(changed), /cargo major/);
    }
    // The sole local/CI/image coverage declaration retains ordinary automatic updates.
    for (const override of [
      { enabled: false },
      { minimumReleaseAge: "0 days" },
      { dependencyDashboardApproval: true },
      { automerge: false },
    ]) {
      const changed = structuredClone(local);
      changed.packageRules.push({
        matchManagers: ["custom.regex"],
        matchDatasources: ["crate"],
        matchPackageNames: ["cargo-llvm-cov"],
        matchFileNames: [".devcontainer/Dockerfile"],
        matchUpdateTypes: ["major"],
        ...override,
      });
      await assert.rejects(() => checkActualPolicy(changed), /Cargo tool/);
    }
    for (const override of [{ automergeType: "branch" }, { platformAutomerge: true }]) {
      const late = structuredClone(local);
      late.packageRules.push({
        matchManagers: ["cargo"],
        matchUpdateTypes: ["lockFileMaintenance"],
        ...override,
      });
      await assert.rejects(() => checkActualPolicy(late), /lock maintenance/);
      const nested = structuredClone(local);
      nested.lockFileMaintenance = { ...nested.lockFileMaintenance, ...override };
      await assert.rejects(() => checkActualPolicy(nested), /lock maintenance/);
    }
    for (const mutation of ["late admission override", "missing", "duplicate", "consumer scope"]) {
      const changed = structuredClone(local);
      const index = changed.packageRules.findIndex(
        (rule) => rule.description === admissionDescription,
      );
      if (mutation === "late admission override") {
        changed.packageRules.push({
          matchManagers: ["custom.regex"],
          matchDatasources: ["github-digest"],
          matchPackageNames: ["Strukturpiloten/docker-lens"],
          automerge: true,
        });
      } else if (mutation === "missing") changed.packageRules.splice(index, 1);
      else if (mutation === "duplicate")
        changed.packageRules.push(structuredClone(changed.packageRules[index]));
      else changed.packageRules[index].matchFileNames = [admissionPaths[0]];
      await assert.rejects(() => checkActualPolicy(changed), /admission/);
    }
    for (const disabledManager of ["none", "github-actions"]) {
      const changed = structuredClone(local);
      changed.packageRules = changed.packageRules.filter(
        (rule) =>
          rule.description !==
          "Native Actions exclusively owns the inventory workflow runner; suppress the legacy regex duplicate only here.",
      );
      if (disabledManager === "github-actions")
        changed.packageRules.push({
          matchManagers: ["custom.regex", "github-actions"],
          matchDatasources: ["github-runners"],
          matchFileNames: [inventoryPath],
          enabled: false,
        });
      await assert.rejects(() => checkActualPolicy(changed), /one enabled runner updater/);
    }
    console.log(
      "Actual native local policy and nineteen late-override/lock/admission counterfactuals passed.",
    );
  } finally {
    process.chdir(parent);
    fs.rmSync(scratch, { recursive: true, force: true });
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});

# Contributing

For code changes, use the Dev Container. For optional repository-wide cleanup, run:

```console
./scripts/format-lint.sh --fix
```

The VS Code task **BoxFerry: Format and lint only (no tests)** runs the same command. You can also
run the complete gate locally when useful:

```console
./scripts/check-all.sh
```

Before changing code:

1. Read `AGENTS.md` and the accepted architecture decisions relevant to the change.
2. Keep native parsing in the Lens repository that owns the format.
3. Keep the neutral model free of native format types.
4. Add positive and negative tests with every behavior change.
5. Update the public documentation when user-visible behavior changes.

Do not silently discard configuration, infer a target version from the development machine, or
put conversion rules in the CLI.

For ordinary pull requests, run applicable formatting, lint, and whitespace checks on changed
files. Documentation-only changes can be checked with file-format tools and Git alone. Local
CI is optional. Every required GitHub check must pass on the reviewed candidate before merge.

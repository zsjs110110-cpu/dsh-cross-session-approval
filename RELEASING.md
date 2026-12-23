# Release to npm

This repository uses .github/workflows/publish.yml with npm Trusted Publishing (GitHub Actions). Configure the package's Trusted Publisher on npmjs.com: user zsjs110110-cpu, repository dsh-cross-session-approval, workflow publish.yml, allow npm publish. No npm write token is required.

1. Merge the reviewed code into main and update package.json (and package-lock.json if present) to a **new** version.
2. Run the project's available checks. Tag that version: `vX.Y.Z` publishes to latest; `next-vX.Y.Z` or `vX.Y.Z-rc.1` publishes to next.
3. Push the tag. The workflow verifies tag/version equality and main ancestry, validates the packed files, then publishes the exact verified tarball. Pull requests and manual runs only validate; they never publish.
4. Confirm the npm version and dist-tag after the workflow succeeds. A released version cannot be overwritten. Do not retag an existing release automatically.

This repository has no checked-in full host test suite. CI checks JavaScript syntax, bundle entry imports, alias/key smoke checks and package contents; real DSH host acceptance remains a separate release requirement.

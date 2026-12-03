#!/usr/bin/env bash
set -euo pipefail

pnpm install --frozen-lockfile
# Warm Corepack for directories whose manifest specifies a different pnpm version.
(cd apps/login && pnpm --version)
go mod download

# Use the repository's generator commands, not copies of their pinned versions.
node <<'JS'
const { execSync } = require('node:child_process');
const { targets } = require('./apps/api/project.json');
for (const target of ['generate-install', 'generate-stubs', 'generate-assets', 'generate-statik']) {
  for (const command of targets[target].options?.commands ?? [targets[target].command]) {
    execSync(command, { shell: '/bin/bash', stdio: 'inherit' });
  }
}
JS

bash console/scripts/install-proto-plugins.sh
export PATH="$PWD/.artifacts/bin/$(go env GOOS)/$(go env GOARCH):$PATH"
(cd console && pnpm run generate)
(cd packages/zitadel-proto && pnpm run generate)
(cd packages/zitadel-client && pnpm run build)

cp deploy/compose/auth-test/karma.cjs console/karma.auth-test.cjs
cp deploy/compose/auth-test/tsconfig.spec.json console/tsconfig.auth-test.spec.json
# Match the Sass search path already used by the Console build without changing its upstream test target.
node <<'JS'
const fs = require('node:fs');
const path = 'console/angular.json';
const workspace = JSON.parse(fs.readFileSync(path, 'utf8'));
const { build, test } = workspace.projects.console.architect;
test.options.stylePreprocessorOptions = build.options.stylePreprocessorOptions;
fs.writeFileSync(path, JSON.stringify(workspace));
JS

# The library downloads and validates its versioned binary archive during build;
# the isolated run uses that archive to initialize a fresh temporary database.
go run deploy/compose/auth-test/prepare-postgres.go

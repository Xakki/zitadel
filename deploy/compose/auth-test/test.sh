#!/usr/bin/env bash
set -euo pipefail

# Host verifies the exact container, mount and network before releasing the tests.
for ((attempt = 0; attempt < 120; attempt++)); do
  [[ ! -f /tmp/auth-test-admitted ]] || break
  sleep 1
done
[[ -f /tmp/auth-test-admitted ]]
if [[ -f /tmp/auth-test-force-failure ]]; then
  echo 'Intentional lifecycle check: exiting 23 before running suites' >&2
  exit 23
fi

work=$(mktemp -d /tmp/auth-test.XXXXXXXX)
export TMPDIR="$work"

run_go() {
  local phase=$1
  shift
  go test -json -count=1 -mod=readonly -timeout=8m -p=2 "$@" | tee "$work/$phase.jsonl"
  node - "$work/$phase.jsonl" "$phase" <<'JS'
const [path, phase] = process.argv.slice(2);
const events = require('node:fs').readFileSync(path, 'utf8').trim().split('\n').map(JSON.parse);
const passed = events.filter(event => event.Action === 'pass' && event.Test);
const expected = phase === 'providers' ? [
  ['/vkid', 'TestSession_FetchUser_Mapping'], ['/yandex', 'TestSession_FetchUser'],
] : [['/projection', 'TestExtIDPRelationalReducers']];
if (!expected.every(([pkg, test]) => passed.some(event => event.Package.endsWith(pkg) && event.Test === test)) ||
    events.some(event => event.Action === 'skip' && event.Test)) {
  throw new Error(`${phase}: required Go tests did not pass without skips`);
}
JS
}

run_go providers ./internal/idp/providers/vkid ./internal/idp/providers/yandex

(
  cd apps/login
  pnpm exec vitest run --maxWorkers=2 --reporter=default --reporter=json \
    --outputFile.json="$work/login.json" src/lib/idp.ext.test.ts src/lib/actions/idp-intent.ext.test.ts \
    src/components/idps/sign-in-with-yandex.test.tsx src/components/idps/sign-in-with-vkid.test.tsx
  node - "$work/login.json" <<'JS'
const result = JSON.parse(require('node:fs').readFileSync(process.argv[2], 'utf8'));
const paths = ['/src/lib/idp.ext.test.ts', '/src/lib/actions/idp-intent.ext.test.ts',
  '/src/components/idps/sign-in-with-yandex.test.tsx', '/src/components/idps/sign-in-with-vkid.test.tsx'];
if (!result.success || result.testResults.length !== paths.length ||
    !paths.every(path => result.testResults.some(file => file.name.endsWith(path) &&
      file.assertionResults.length > 0 && file.assertionResults.every(test => test.status === 'passed')))) {
  throw new Error('Login: all selected specs must execute and pass without skips');
}
JS
)

(
  cd console
  pnpm exec ng test console --watch=false --karma-config=karma.auth-test.cjs \
    --ts-config=tsconfig.auth-test.spec.json \
    --include='src/app/modules/providers/ext-provider/ext-provider-requests.spec.ts' \
    --include='src/app/services/login-policy.service.spec.ts' | tee "$work/console.log"
  grep -Fx 'AUTH_TEST_SUITE_PASSED native-provider-requests' "$work/console.log"
  grep -Fx 'AUTH_TEST_SUITE_PASSED login-policy-service' "$work/console.log"
)

run_go relational -run '^TestExtIDPRelationalReducers$' ./internal/query/projection

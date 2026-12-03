function AuthTestEvidence(baseReporterDecorator) {
  baseReporterDecorator(this);
  const suites = new Map([
    ['requests of the native providers', 'native-provider-requests'],
    ['LoginPolicyService', 'login-policy-service'],
  ]);
  const passed = new Set();
  this.onSpecComplete = (_browser, result) => {
    const suite = suites.get(result.suite[0]);
    if (suite && result.success && !result.skipped) passed.add(suite);
  };
  this.onRunComplete = () => {
    for (const suite of passed) this.write(`\nAUTH_TEST_SUITE_PASSED ${suite}\n`);
  };
}
AuthTestEvidence.$inject = ['baseReporterDecorator'];

module.exports = (config) => config.set({
  hostname: '127.0.0.1',
  listenAddress: '127.0.0.1',
  frameworks: ['jasmine'],
  plugins: [require('karma-jasmine'), require('karma-chrome-launcher'), { 'reporter:auth-test-evidence': ['type', AuthTestEvidence] }],
  reporters: ['progress', 'auth-test-evidence'],
  browsers: ['ChromeHeadlessAuthTest'],
  customLaunchers: {
    ChromeHeadlessAuthTest: { base: 'ChromeHeadless', flags: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage'] },
  },
  singleRun: true,
  failOnEmptyTestSuite: true,
  failOnSkippedTests: true,
  browserNoActivityTimeout: 120000,
});

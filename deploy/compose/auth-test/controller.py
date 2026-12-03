#!/usr/bin/env python3
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[2]
ROOT = SOURCE.parent
PROJECT = 'auth-zitadel-test'
CONTAINER = PROJECT + '-runner'
VOLUME = PROJECT + '_cache'
IMAGE = 'localhost/auth-zitadel:test'
OWNER = 'com.docker.compose.project'
RUN_LABEL = 'pro.xakki.auth-test.run'
CACHE_LABEL = 'pro.xakki.auth-test.volume'
HASH_LABEL = 'pro.xakki.auth-test.snapshot'
CID_PATTERN = r'[a-f0-9]{64}'
RUNNER = HERE.relative_to(SOURCE)
INPUTS = ('Containerfile', 'prepare.sh', 'prepare-postgres.go', 'test.sh', 'karma.cjs', 'tsconfig.spec.json')
NEW_BRAND_ASSETS = {Path(directory, name) for directory in (
    'apps/login/public/idp', 'internal/api/ui/login/static/resources/images/idp',
) for name in ('yandex.svg', 'vkid.svg')}
BLOCKED = {'.git', '.runtime', 'tmp', 'node_modules', '.nx', '.angular', '.next', '.artifacts', '.cache', '.pnpm-store', 'dist', 'coverage', '.env', '.npmrc', '.netrc', '.docker', '.ssh', '.secrets', 'secrets'}


class Interrupted(Exception):
    def __init__(self, signum):
        self.status = 128 + signum
        super().__init__(f'interrupted by signal {signum}')


def interrupt(signum, _frame):
    raise Interrupted(signum)


def call(*args, capture=True, timeout=30, **kwargs):
    kwargs.setdefault('stdout', subprocess.PIPE if capture else None)
    return subprocess.run(args, check=True, timeout=timeout, **kwargs).stdout


def docker(*args, capture=True, timeout=30, **kwargs):
    return call(*ENGINE, *args, capture=capture, timeout=timeout, env=ENV, **kwargs)


def compose(run, *args, **kwargs):
    return call(*ENGINE, 'compose', '--env-file', '/dev/null', '--project-name', PROJECT,
                '--project-directory', str(HERE), '-f', str(HERE / 'compose.yml'), *args,
                env={**ENV, 'AUTH_TEST_RUN': run}, **kwargs)


def verify_model(run):
    data = json.loads(compose(run, 'config', '--format', 'json'))
    services, volumes = data['services'], data['volumes']
    service = services['tests']
    assert data['name'] == PROJECT and set(services) == {'tests'} and set(volumes) == {'cache'}
    assert not any(data.get(key) for key in ('networks', 'secrets', 'configs'))
    assert service['image'] == IMAGE and service['network_mode'] == 'none' and service['pull_policy'] == 'never'
    assert service.get('labels', {}).get(RUN_LABEL) == run
    assert not any(service.get(key) for key in ('ports', 'env_file', 'environment', 'build', 'depends_on', 'privileged'))
    mount, = service['volumes']
    assert (mount['type'], mount['source'], mount['target']) == ('volume', 'cache', '/cache')
    assert volumes['cache']['name'] == VOLUME and not volumes['cache'].get('external')
    assert volumes['cache']['labels'][CACHE_LABEL] == 'go-build-cache'
    return data


def context_paths():
    tracked = call('git', '-C', str(SOURCE), 'ls-files', '--cached', '-z').split(b'\0')
    paths = {Path(os.fsdecode(path)) for path in tracked if path}
    paths = {path for path in paths if not path.is_relative_to(RUNNER)}
    paths |= {RUNNER / name for name in INPUTS}
    paths |= {path for path in NEW_BRAND_ASSETS if (SOURCE / path).is_file()}
    for path in sorted(paths):
        if any(part in BLOCKED or part.startswith('.env.') for part in path.parts):
            continue
        if path.suffix.lower() in {'.pem', '.key', '.p12', '.pfx', '.dump'}:
            continue
        source = SOURCE / path
        if not source.parent.resolve().is_relative_to(SOURCE):
            raise RuntimeError(f'context path escaped checkout: {path}')
        try:
            mode = source.lstat().st_mode
        except FileNotFoundError:
            if path.is_relative_to(RUNNER):
                raise
            continue
        if not stat.S_ISREG(mode) and not stat.S_ISLNK(mode):
            raise RuntimeError(f'unsupported context path: {path}')
        if stat.S_ISLNK(mode) and not source.resolve().is_relative_to(SOURCE):
            raise RuntimeError(f'context symlink escaped checkout: {path}')
        yield path, source


def stream_snapshot(destination=None):
    digest = hashlib.sha256()

    class Sink:
        def write(self, block):
            digest.update(block)
            if destination is not None:
                destination.write(block)
            return len(block)

    def normalize(entry):
        entry.uid = entry.gid = entry.mtime = 0
        entry.uname = entry.gname = ''
        entry.mode = 0o755 if entry.mode & 0o111 else 0o644
        entry.pax_headers.clear()
        return entry

    with tarfile.open(fileobj=Sink(), mode='w|', format=tarfile.PAX_FORMAT) as stream:
        for path, source in context_paths():
            stream.add(source, arcname=path.as_posix(), recursive=False, filter=normalize)
    return digest.hexdigest()


def inventory():
    return docker('ps', '-aq', '--no-trunc', '--filter', f'label={OWNER}={PROJECT}').decode().split()


def networks():
    return docker('network', 'ls', '-q', '--filter', f'label={OWNER}={PROJECT}').decode().split()


def verify_volume(required=False):
    names = docker('volume', 'ls', '-q', '--filter', f'name=^{VOLUME}$').decode().splitlines()
    if VOLUME not in names and not required:
        return
    item, = json.loads(docker('volume', 'inspect', VOLUME))
    labels = item.get('Labels') or {}
    if (item['Name'] != VOLUME or item['Driver'] != 'local' or item.get('Options') or
            labels.get(OWNER) != PROJECT or labels.get('com.docker.compose.volume') != 'cache' or
            labels.get(CACHE_LABEL) != 'go-build-cache'):
        raise RuntimeError(f'refusing to reuse volume without exact Compose ownership: {VOLUME}')


def preflight():
    existing = inventory()
    conflicts = docker('ps', '-aq', '--no-trunc', '--filter', f'name=^/{CONTAINER}$').decode().split()
    # The independent volume filter also sees non-Compose consumers.
    consumers = docker('ps', '-aq', '--no-trunc', '--filter', f'volume={VOLUME}').decode().split()
    if existing or conflicts or consumers or networks():
        raise RuntimeError(f'test stand is not empty: {existing + conflicts + consumers}; refusing to adopt resources')
    verify_volume()


def build_if_needed(force=False):
    expected = stream_snapshot()
    tags = docker('image', 'ls', '--format', '{{.Repository}}:{{.Tag}}', IMAGE).decode().splitlines()
    if IMAGE in tags and not force:
        label = docker('image', 'inspect', '--format', '{{index .Config.Labels "' + HASH_LABEL + '"}}', IMAGE)
        if label.decode().strip() == expected:
            if stream_snapshot() != expected:
                raise RuntimeError('checkout changed during snapshot verification')
            return expected
    receipt = WORK / 'image-id'
    # GNU timeout also bounds the producer if Docker stops consuming the streamed context.
    build = ('timeout', '--kill-after=15s', '90m', *ENGINE, 'build', '--iidfile', str(receipt),
             '--label', f'{HASH_LABEL}={expected}', '-f', str(RUNNER / 'Containerfile'), '-')
    with subprocess.Popen(build, stdin=subprocess.PIPE, env=ENV) as process:
        try:
            actual = stream_snapshot(process.stdin)
            process.stdin.close()
            status = process.wait()
        except BaseException:
            process.kill()
            process.wait()
            raise
    if status:
        raise subprocess.CalledProcessError(status, build)
    if actual != expected or stream_snapshot() != expected:
        raise RuntimeError('checkout changed during build; candidate will not receive :test tag')
    image_id = receipt.read_text().strip()
    if not re.fullmatch('sha256:' + CID_PATTERN, image_id):
        raise RuntimeError('bad build image ID receipt')
    docker('image', 'tag', image_id, IMAGE)
    label = docker('image', 'inspect', '--format', '{{index .Config.Labels "' + HASH_LABEL + '"}}', IMAGE)
    if label.decode().strip() != expected:
        raise RuntimeError('snapshot label readback failed')
    return expected


def inspect_owned(cid, run):
    item, = json.loads(docker('container', 'inspect', cid))
    labels = item['Config']['Labels']
    if (item['Id'] != cid or item['Name'] != '/' + CONTAINER or labels.get(OWNER) != PROJECT or
            labels.get('com.docker.compose.service') != 'tests' or labels.get(RUN_LABEL) != run):
        raise RuntimeError(f'ownership mismatch for {cid}; no removal attempted')
    return item


def execute(run, expected_snapshot, force_failure):
    receipt = WORK / 'container-id'
    exit_status = 0
    try:
        image, = json.loads(docker('image', 'inspect', IMAGE))
        expected_image = image['Id']
        if image['Config']['Labels'].get(HASH_LABEL) != expected_snapshot:
            raise RuntimeError('local image tag no longer points at the verified snapshot')
        with receipt.open('xb') as out:
            compose(run, 'run', '--detach', '--no-deps', '--pull', 'never', '--name', CONTAINER,
                    '-e', 'HTTP_PROXY=', '-e', 'HTTPS_PROXY=', '-e', 'ALL_PROXY=', '-e', 'NO_PROXY=',
                    '-e', 'http_proxy=', '-e', 'https_proxy=', '-e', 'all_proxy=', '-e', 'no_proxy=',
                    'tests', stdout=out, capture=False, timeout=100)
        cid = receipt.read_text().strip()
        if not re.fullmatch(CID_PATTERN, cid):
            raise RuntimeError('Compose did not return a full container ID')
        item = inspect_owned(cid, run)
        mount, = item['Mounts']
        host = item['HostConfig']
        if (item['Image'] != expected_image or host['NetworkMode'] != 'none' or host.get('PortBindings') or
                host.get('AutoRemove') or host.get('Privileged') or
                (mount['Type'], mount['Name'], mount['Destination'], mount['RW']) != ('volume', VOLUME, '/cache', True) or
                set(item['NetworkSettings'].get('Networks') or {}) - {'none'} or inventory() != [cid] or networks()):
            raise RuntimeError(f'isolated runtime contract failed for {cid}')
        verify_volume(required=True)
        print(f'Admitted {cid}: isolated network, only {VOLUME}', flush=True)
        if force_failure:
            docker('exec', cid, 'touch', '/tmp/auth-test-force-failure')
        docker('exec', cid, 'touch', '/tmp/auth-test-admitted')
        result = docker('wait', cid, timeout=1800).decode().strip()
        if not result.isdecimal() or int(result) > 255:
            raise RuntimeError(f'invalid Docker wait status for {cid}')
        exit_status = int(result)
        docker('logs', cid, capture=False)
    except (Exception, KeyboardInterrupt) as error:
        print(error, file=sys.stderr)
        if exit_status == 0:
            exit_status = status_of(error)
    finally:
        # An already received interrupt must not cancel verification/removal midway.
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, signal.SIG_IGN)
        try:
            cid = receipt.read_text().strip() if receipt.exists() else ''
            if re.fullmatch(CID_PATTERN, cid):
                item = inspect_owned(cid, run)
                if item['State']['Running']:
                    docker('stop', '--time', '10', cid, timeout=25)
                docker('container', 'rm', cid)
                if cid in docker('ps', '-aq', '--no-trunc', '--filter', f'id={cid}').decode().split():
                    raise RuntimeError(f'container still exists: {cid}')
            preflight()
            if cid:
                verify_volume(required=True)
            print(f'{PROJECT}: zero containers and networks; Compose cache preserved; result={exit_status}', flush=True)
        except Exception as error:
            print(f'Cleanup not verified: {error}; receipt: {receipt}', file=sys.stderr)
            exit_status = exit_status or 1
    return exit_status


def status_of(error):
    if isinstance(error, Interrupted):
        return error.status
    if isinstance(error, subprocess.TimeoutExpired):
        return 124
    if isinstance(error, subprocess.CalledProcessError):
        return error.returncode if error.returncode > 0 else 128 - error.returncode
    return 1


def main():
    global ENGINE, ENV, WORK
    action, = sys.argv[1:]
    if action not in {'config', 'build', 'test', 'prove-failure'}:
        raise RuntimeError('unknown test controller action')
    os.umask(0o077)
    state = ROOT / 'tmp/auth-test'
    state.mkdir(parents=True, exist_ok=True)
    with (state / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        WORK = Path(tempfile.mkdtemp(prefix='run-', dir=state))
        config = WORK / 'docker-config'
        config.mkdir()
        ENGINE = ('/usr/bin/docker', '--config', str(config), '--host', 'unix:///var/run/docker.sock')
        ENV = {key: os.environ[key] for key in ('PATH', 'HOME', 'LANG', 'XDG_RUNTIME_DIR') if key in os.environ}
        run = uuid.uuid4().hex
        model = verify_model(run)
        if action == 'config':
            print(json.dumps(model, indent=2))
            return 0
        preflight()
        snapshot = build_if_needed(force=action == 'build')
        if action == 'build':
            return 0
        preflight()
        return execute(run, snapshot, force_failure=action == 'prove-failure')


if __name__ == '__main__':
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'auth test: {exc}', file=sys.stderr)
        sys.exit(status_of(exc))

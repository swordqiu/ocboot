#!/usr/bin/env python3
# encoding: utf-8
"""Pick a target Python that the controller's Ansible can actually run.

Ansible 2.17+ dropped Python 2.7 and 3.6 on managed nodes, and its
interpreter discovery no longer looks at /usr/bin/python. A CentOS 7 host
that only has Python 2.7 then fails in the setup module while trying to
exec a missing /usr/bin/python3.

CentOS 7's yum bindings are Python 2, and this playbook installs packages
with the yum module, so the compatible controller for that host is
ansible-core 2.16 (the ansible 9.x line), talking to /usr/bin/python.
"""

import os
import re
import shlex
import shutil
import subprocess
import sys

import yaml

from lib import utils


PROBE_SCRIPT = r'''
for p in \
  /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 \
  /usr/bin/python3.10 /usr/bin/python3.9 /usr/bin/python3.8 \
  /usr/bin/python3.7 /usr/bin/python3.6 /usr/bin/python3 \
  /usr/local/bin/python3 /usr/bin/python2.7 /usr/bin/python2 /usr/bin/python
do
  if [ -x "$p" ]; then
    ver=$("$p" -c 'import sys; print("%d %d" % sys.version_info[:2])' 2>/dev/null) || continue
    echo "$ver $p"
  fi
done
exit 0
'''

ANSIBLE_216_SPEC = 'ansible>=9,<10'
ANSIBLE_216_VENV = os.path.expanduser('~/.local/share/ocboot/ansible-2.16')

_CORE_RE = re.compile(r'core\s+(\d+)\.(\d+)\.(\d+)')
_PLAIN_RE = re.compile(r'(\d+)\.(\d+)\.(\d+)')
_VERSIONED_BIN_RE = re.compile(r'\d+\.\d+$')


def min_target_python(core_version):
    """Minimum (major, minor) a managed node must have for this ansible-core."""
    if core_version is None:
        return (3, 8)
    major, minor = core_version[0], core_version[1]
    if (major, minor) >= (2, 20):
        return (3, 9)
    if (major, minor) >= (2, 18):
        return (3, 8)
    if (major, minor) >= (2, 17):
        return (3, 7)
    return (2, 7)


def parse_ansible_core_version(text):
    if not text:
        return None
    match = _CORE_RE.search(text) or _PLAIN_RE.search(text)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def parse_probe_output(output):
    found = []
    for line in (output or '').splitlines():
        parts = line.split()
        if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        found.append((int(parts[0]), int(parts[1]), parts[2]))
    return found


def select_interpreter(found, core_version):
    """Return the best interpreter path for core_version, or None."""
    minimum = min_target_python(core_version)
    ok = [item for item in found if (item[0], item[1]) >= minimum]
    if not ok:
        return None

    def sort_key(item):
        major, minor, path = item
        # On a version tie, python3.11 is a clearer choice than python3.
        versioned = 1 if _VERSIONED_BIN_RE.search(path) else 0
        return (major, minor, versioned)

    return max(ok, key=sort_key)[2]


def host_plan(found, current_core):
    """Return (interpreter_path, needs_ansible_216).

    current_core is the controller ansible-core version, or None when
    ansible-playbook is not installed.
    """
    if current_core is None:
        modern = select_interpreter(found, (2, 18, 0))
        if modern:
            return modern, False
        legacy = select_interpreter(found, (2, 16, 0))
        if legacy:
            return legacy, True
        return None, False

    chosen = select_interpreter(found, current_core)
    if chosen:
        return chosen, False
    if current_core >= (2, 17):
        legacy = select_interpreter(found, (2, 16, 0))
        if legacy:
            return legacy, True
    return None, False


def host_endpoint(name, hvars):
    hvars = hvars or {}
    host = hvars.get('ansible_host') or name
    user = hvars.get('ansible_user') or 'root'
    port = int(hvars.get('ansible_port') or 22)
    local = hvars.get('ansible_connection') == 'local'
    key = hvars.get('ansible_ssh_private_key_file') or ''
    extra = hvars.get('ansible_ssh_common_args') or ''
    return (local, user, str(host), port, key, extra)


_CONN_KEYS = (
    'ansible_user',
    'ansible_port',
    'ansible_ssh_private_key_file',
    'ansible_ssh_common_args',
    'ansible_connection',
)


def iter_host_maps(node, inherited=None):
    inherited = dict(inherited or {})
    if not isinstance(node, dict):
        return
    group_vars = node.get('vars')
    if isinstance(group_vars, dict):
        inherited = dict(inherited)
        inherited.update(group_vars)
    hosts = node.get('hosts')
    if isinstance(hosts, dict):
        yield hosts, inherited
    children = node.get('children')
    if isinstance(children, dict):
        for child in children.values():
            for item in iter_host_maps(child, inherited):
                yield item


def _connection_defaults(extra_vars):
    defaults = {}
    if not isinstance(extra_vars, dict):
        return defaults
    for key in _CONN_KEYS:
        value = extra_vars.get(key)
        if value not in (None, ''):
            defaults[key] = value
    return defaults


def assign_inventory_interpreters(data, probe, current_core, extra_vars=None):
    """Set ansible_python_interpreter on every inventory host.

    probe(endpoint) -> list of (major, minor, path).
    Returns True when the playbook must run under ansible-core 2.16.
    """
    if not isinstance(data, dict):
        return False
    root = data.get('all') if isinstance(data.get('all'), dict) else data
    defaults = _connection_defaults(extra_vars)
    cache = {}
    needs_216 = False
    for hosts, inherited in iter_host_maps(root):
        for name, hvars in list(hosts.items()):
            if not isinstance(hvars, dict):
                hvars = {}
                hosts[name] = hvars
            # Extra vars (-e) outrank inventory, matching Ansible.
            effective = dict(inherited)
            effective.update(hvars)
            effective.update(defaults)
            endpoint = host_endpoint(name, effective)
            if endpoint not in cache:
                cache[endpoint] = probe(endpoint)
            path, needs = host_plan(cache[endpoint], current_core)
            if not path:
                _local, user, host, port, _key, _extra = endpoint
                raise RuntimeError(
                    'No usable Python on %s@%s:%s. CentOS 7 needs /usr/bin/python '
                    '(2.7) or /usr/bin/python3.' % (user, host, port)
                )
            if needs:
                needs_216 = True
            previous = hvars.get('ansible_python_interpreter')
            hvars['ansible_python_interpreter'] = path
            if previous != path:
                print('Set ansible_python_interpreter=%s on %s' % (path, endpoint[2]))
    return needs_216


def detect_ansible_core_version():
    if shutil.which('ansible-playbook') is None:
        return None
    try:
        output = subprocess.check_output(
            ['ansible-playbook', '--version'],
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return parse_ansible_core_version(output)


def _ssh_cmd(endpoint):
    local, user, host, port, key, extra = endpoint
    if local:
        return ['sh', '-s']
    cmd = [
        'ssh',
        '-o', 'StrictHostKeyChecking=no',
        '-o', 'PasswordAuthentication=no',
        '-o', 'BatchMode=yes',
        '-o', 'ConnectTimeout=20',
        '-p', str(port),
    ]
    if key:
        cmd.extend(['-i', key])
    if extra:
        cmd.extend(shlex.split(extra))
    if ':' in host:
        target = '%s@[%s]' % (user, host)
    else:
        target = '%s@%s' % (user, host)
    cmd.extend([target, 'sh', '-s'])
    return cmd


def probe_endpoint(endpoint):
    proc = subprocess.run(
        _ssh_cmd(endpoint),
        input=PROBE_SCRIPT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=60,
    )
    found = parse_probe_output(proc.stdout)
    if found:
        return found
    _local, user, host, port, _key, _extra = endpoint
    detail = (proc.stderr or '').strip()
    raise RuntimeError(
        'Cannot list Python on %s@%s:%s (rc=%s). %s'
        % (user, host, port, proc.returncode, detail)
    )


def _python_version(path):
    try:
        output = subprocess.check_output(
            [path, '-c', 'import sys; print("%d.%d" % sys.version_info[:2])'],
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        ).strip()
        major, minor = output.split('.')
        return int(major), int(minor)
    except (OSError, subprocess.CalledProcessError, ValueError):
        return None


def _python_for_venv():
    candidates = [
        sys.executable,
        '/usr/bin/python3.12',
        '/usr/bin/python3.11',
        '/usr/bin/python3.10',
        '/usr/local/bin/python3.12',
        '/usr/local/bin/python3.11',
        '/usr/local/bin/python3.10',
        '/usr/bin/python3',
    ]
    seen = set()
    fallback = None
    for path in candidates:
        if not path or path in seen:
            continue
        seen.add(path)
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            continue
        version = _python_version(path)
        if version is None:
            continue
        if (3, 10) <= version <= (3, 12):
            return path
        if fallback is None and version >= (3, 8):
            fallback = path
    if fallback:
        print('Warning: no Python 3.10-3.12 found for Ansible 2.16; trying %s' % fallback)
        return fallback
    raise RuntimeError(
        'Python 3.10+ is required on the controller to install Ansible 2.16 '
        'for CentOS 7 hosts that only have Python 2.7.'
    )


def _version_of_binary(binary):
    try:
        output = subprocess.check_output(
            [binary, '--version'],
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return parse_ansible_core_version(output)


def ensure_ansible_216():
    """Install ansible 9.x (ansible-core 2.16) into a private venv and return its binary."""
    binary = os.path.join(ANSIBLE_216_VENV, 'bin', 'ansible-playbook')
    current = _version_of_binary(binary) if os.path.isfile(binary) else None
    if current and (2, 16, 0) <= current < (2, 17, 0):
        return binary

    py = _python_for_venv()
    parent = os.path.dirname(ANSIBLE_216_VENV)
    os.makedirs(parent, exist_ok=True)
    pip = os.path.join(ANSIBLE_216_VENV, 'bin', 'pip')
    if os.path.isdir(ANSIBLE_216_VENV) and not os.path.isfile(pip):
        shutil.rmtree(ANSIBLE_216_VENV)
    if not os.path.isdir(ANSIBLE_216_VENV):
        try:
            subprocess.check_call([py, '-m', 'venv', ANSIBLE_216_VENV])
        except subprocess.CalledProcessError:
            raise RuntimeError(
                'Failed to create %s with %s. Install the python3-venv package and retry.'
                % (ANSIBLE_216_VENV, py)
            )
    cmd = [pip, 'install', ANSIBLE_216_SPEC]
    mirror = os.environ.get('OCBOOT_PIP_MIRROR') or os.environ.get('PIP_INDEX_URL')
    if mirror:
        cmd.extend(['-i', mirror])
    print('Installing Ansible 2.16 (%s) into %s' % (ANSIBLE_216_SPEC, ANSIBLE_216_VENV))
    subprocess.check_call(cmd)
    installed = _version_of_binary(binary)
    if not installed or not ((2, 16, 0) <= installed < (2, 17, 0)):
        raise RuntimeError(
            'Expected ansible-core 2.16 from %s, got %s' % (binary, installed)
        )
    return binary


def prepare_inventory_python(inventory_path, extra_vars=None):
    """Write per-host ansible_python_interpreter. Return an ansible-playbook path, or None."""
    if not inventory_path or not os.path.isfile(inventory_path):
        return None
    with open(inventory_path, 'r') as handle:
        try:
            data = yaml.safe_load(handle)
        except yaml.YAMLError:
            return None
    if not isinstance(data, dict):
        return None
    root = data.get('all') if isinstance(data.get('all'), dict) else data
    if not list(iter_host_maps(root)):
        return None
    current = detect_ansible_core_version()
    needs_216 = assign_inventory_interpreters(data, probe_endpoint, current, extra_vars)
    with open(inventory_path, 'w') as handle:
        handle.write(utils.to_yaml(data))
    if not needs_216:
        return None
    binary = ensure_ansible_216()
    print(
        'Target Python is older than the installed Ansible supports '
        '(CentOS 7 Python 2.7/3.6). Using %s for this run.' % binary
    )
    return binary

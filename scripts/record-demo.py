"""Записать docs/demo.gif на macOS или Linux с помощью vhs, ttyd, ffmpeg и uv.

Локальная модель: python3 scripts/record-demo.py --local-port 18091
Платный API с настроенным ключом: python3 scripts/record-demo.py --gigachat
"""
import argparse
import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def configure_gigachat(state):
    source = Path(os.environ.get('RCODE_HOME', Path.home() / '.rcode'))
    if 'RCODE_HOME' not in os.environ and not source.exists():
        if sys.platform == 'darwin':
            source = Path.home() / 'Library/Application Support/rcode'
        else:
            source = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config') / 'rcode'
    settings = json.loads((source / 'config.json').read_text())
    provider = settings['providers']['gigachat']
    provider['model'] = 'GigaChat-3-Ultra'
    credential = os.environ.get('RCODE_GIGACHAT_AUTH_KEY') or os.environ.get('GIGACHAT_AUTH_KEY')
    if not credential:
        credential = os.environ.get('GIGACHAT_CREDENTIALS')
    if not credential and (source / 'credentials.json').is_file():
        saved = json.loads((source / 'credentials.json').read_text())
        credential = saved['providers'].get('gigachat')
    if not credential:
        raise SystemExit('Сначала подключите GigaChat: rcode connect gigachat')
    files = {
        'config.json': {'version': 1, 'active': 'gigachat', 'providers': {'gigachat': provider}},
        'credentials.json': {'version': 1, 'providers': {'gigachat': credential}},
    }
    for name, value in files.items():
        with os.fdopen(os.open(state / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
            json.dump(value, stream)
    if (source / 'certificates').is_dir():
        shutil.copytree(source / 'certificates', state / 'certificates')


def check_sources(project):
    # pytest уже отработал в песочнице. Не импортируем сгенерированный код на хосте.
    def parse(name):
        return ast.parse((project / name).read_text(encoding='utf-8'))

    routes = {
        node.args[0].value for node in ast.walk(parse('main.py'))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == 'get' and node.args and isinstance(node.args[0], ast.Constant)
    }
    tests = [node for node in parse('test_main.py').body
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith('test_')]
    if not {'/health', '/greet'} <= routes or len(tests) != 2:
        raise SystemExit('Ожидались GET /health, GET /greet и два теста')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--local-port', type=int, help='порт локального сервера без ключа')
    source.add_argument('--gigachat', action='store_true', help='GigaChat-3-Ultra, расходует баланс API')
    parser.add_argument('--binary', type=Path, help='путь к rcode текущей версии')
    args = parser.parse_args()
    if args.local_port is not None and not 1 <= args.local_port <= 65535:
        parser.error('Укажите порт от 1 до 65535')
    if sys.platform not in ('darwin', 'linux'):
        parser.error('Для записи демо нужна macOS или Linux')

    repo = Path(__file__).resolve().parent.parent
    version = re.search(r'^version = "([^"]+)"', (repo / 'Cargo.toml').read_text(), re.M).group(1)
    binary = args.binary or repo / 'target/release/rcode'
    if not binary.is_file() or subprocess.check_output([binary, '--version'], text=True).strip() != f'rcode {version}':
        parser.error(f'Нужен rcode {version}. Выполните cargo build --release --locked или задайте --binary')

    with tempfile.TemporaryDirectory(prefix='rcode-', dir='/tmp') as temp:
        root = Path(temp)
        project, state, binaries = root / 'hello-api', root / 'state', root / 'bin'
        for directory in (project, state, binaries):
            directory.mkdir(mode=0o700)
        shutil.copy2(binary, binaries / 'rcode')
        # Внешнее окружение Python недоступно shell в режиме workspace-write.
        venv = project / '.venv'
        python = venv / 'bin/python'
        subprocess.run(['uv', 'venv', '--python', sys.executable, venv], cwd=root, check=True)
        subprocess.run(['uv', 'pip', 'install', '--python', python, '--link-mode', 'copy',
                        'fastapi', 'httpx2', 'pytest'], cwd=root, check=True)
        env = {k: os.environ[k] for k in ('HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'SHELL') if k in os.environ}
        env.update(RCODE_HOME=str(state), RCODE_DEMO_PROJECT=str(project),
                   PATH=os.pathsep.join([str(binaries), str(python.parent), os.environ['PATH']]))
        if args.gigachat:
            configure_gigachat(state)
        else:
            # Непустой RCODE_HOME исключает перенос старых пользовательских настроек.
            (state / 'config.json').write_text('{"version":1,"active":"local","providers":{}}')
            subprocess.run(['rcode', 'local', 'add', 'demo', '--base-url', f':{args.local_port}',
                            '--thinking', 'off', '--activate'], cwd=project, env=env, check=True, timeout=30)
        subprocess.run(['vhs', repo / 'docs/demo.tape'], cwd=root, env=env, check=True, timeout=270)
        check_sources(project)
        shutil.copyfile(root / 'demo.gif', repo / 'docs/demo.gif')
        print(f'rcode {version} · запись сохранена в docs/demo.gif')


if __name__ == '__main__':
    main()

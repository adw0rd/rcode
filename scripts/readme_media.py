"""Обновить имена изображений в README или проверить их с флагом --check."""
import argparse
import hashlib
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
IMAGE = re.compile(r'!\[[^\]\n]*\]\((docs/(?:screenshots/)?[\w][\w.-]*\.(?:gif|png|jpe?g|webp))\)')
VERSION = re.compile(r'-v\d+\.\d+\.\d+(?:[-+][\w.-]+)?-([a-f0-9]{12})$')


def current_version():
    manifest = (ROOT / 'Cargo.toml').read_text(encoding='utf-8')
    return re.search(r'^version = "([^"]+)"', manifest, re.M).group(1)


def update_media(*, check=False, demo=None):
    readme = ROOT / 'README.md'
    text = readme.read_text(encoding='utf-8')
    images = sorted(set(IMAGE.findall(text)))
    demos = [p for p in images if p.endswith('.gif') and VERSION.sub('', Path(p).stem) == 'demo']
    if len(demos) != 1:
        raise SystemExit('Ожидалась одна ссылка на GIF с демонстрацией rcode в README.md')
    demo_path = demos[0]

    version = current_version()
    changes = []
    if demo is not None:
        images = demos
    for path in images:
        old = ROOT / path
        if not old.is_file():
            raise SystemExit(f'Файл из README.md не найден: {path}')
        data = (demo or old).read_bytes()
        digest = hashlib.sha256(data).hexdigest()[:12]
        tag = VERSION.search(old.stem)
        # При выпуске новой версии сохраняем URL неизменённых изображений.
        if tag and tag[1] == digest and (demo is None or old.read_bytes() == data):
            continue
        stem = VERSION.sub('', old.stem)
        new = old.with_name(f'{stem}-v{version}-{digest}{old.suffix}')
        if new.exists():
            raise SystemExit(f'Файл уже существует: {new}')
        target = new.relative_to(ROOT).as_posix()
        print(f'{path} → {target}')
        changes.append((old, new, data))
        text = text.replace(f']({path})', f']({target})')
        if path == demo_path:
            demo_path = target

    if changes:
        if check:
            raise SystemExit('Обновите имена изображений командой python3 scripts/readme_media.py')
        for _, new, data in changes:
            with new.open('xb') as stream:
                stream.write(data)
        readme.write_text(text, encoding='utf-8')
        for old, _, _ in changes:
            old.unlink()
    return demo_path


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='проверить ссылки без записи')
    update_media(check=parser.parse_args().check)

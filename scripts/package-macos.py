#!/usr/bin/env python3
"""Build a local, ad-hoc signed Remora.app. Requires macOS and Xcode CLI tools."""
import json
import pathlib
import plistlib
import shutil
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parents[1]
if sys.platform != 'darwin':
    raise SystemExit('Run this script on macOS.')

def run(*args):
    subprocess.run(args, cwd=root, check=True)

run('cargo', 'build', '-p', 'remora-client', '--release', '--locked')
metadata = subprocess.check_output(['cargo', 'metadata', '--no-deps', '--format-version', '1'], cwd=root)
metadata = json.loads(metadata)
target = pathlib.Path(metadata['target_directory'])
binary = target / 'release/remora'
app = root / 'artifacts/Remora.app'
if app.exists():
    shutil.rmtree(app)
macos = app / 'Contents/MacOS'
resources = app / 'Contents/Resources'
macos.mkdir(parents=True)
resources.mkdir()
shutil.copy2(binary, macos / 'remora')
version = next(p['version'] for p in metadata['packages'] if p['name'] == 'remora-client')
with (app / 'Contents/Info.plist').open('wb') as f:
    plistlib.dump(dict(CFBundleExecutable='remora', CFBundleIdentifier='dev.renner.remora',
                      CFBundleName='Remora', CFBundleDisplayName='Remora', CFBundlePackageType='APPL',
                      CFBundleShortVersionString=version, CFBundleVersion=version,
                      CFBundleIconFile='Remora', LSMinimumSystemVersion='14.0',
                      NSHighResolutionCapable=True,
                      NSAppleEventsUsageDescription='Open SSH connections in Terminal when you connect.',
                      NSMicrophoneUsageDescription='Share your microphone with a remote desktop when you enable microphone sharing.',
                      NSCameraUsageDescription='Share your camera with a remote desktop when you enable camera sharing.' ), f)
iconset = root / 'artifacts/Remora.iconset'
iconset.mkdir(exist_ok=True)
for size in (16, 32, 128, 256, 512):
    for scale in (1, 2):
        suffix = '@2x' if scale == 2 else ''
        run(str(binary), '--icon-png', str(iconset / f'icon_{size}x{size}{suffix}.png'),
            '--icon-size', str(size * scale))
run('iconutil', '-c', 'icns', str(iconset), '-o', str(resources / 'Remora.icns'))
shutil.rmtree(iconset)
for name in ('LICENSE-MIT', 'LICENSE-APACHE'):
    shutil.copy2(root / name, resources / name)
# MuPDF is a separate XPS-to-PDF converter, invoked only for print jobs.
converter = shutil.which('mutool')
if not converter:
    raise SystemExit('Install mupdf-tools to package XPS printing support.')
# This build must be self-contained. Refuse an executable with Homebrew dylibs.
linked = subprocess.check_output(['otool', '-L', converter], text=True)
if '/opt/homebrew/' in '\n'.join(linked.splitlines()[1:]) or '/usr/local/' in '\n'.join(linked.splitlines()[1:]):
    raise SystemExit('MuPDF must be built without external non-system dylibs.')
shutil.copy2(converter, resources / 'mutool')
prefix = pathlib.Path(converter).resolve().parents[1]
license_file = prefix / 'COPYING'
if not license_file.exists():
    raise SystemExit('MuPDF COPYING license was not found.')
shutil.copy2(license_file, resources / 'MuPDF-COPYING')
(resources / 'MuPDF-NOTICE.txt').write_text(
    'MuPDF mutool is a separate program, licensed under AGPL-3.0-or-later.\n'
    'Source: https://mupdf.com/releases/ and https://github.com/ArtifexSoftware/mupdf\n'
    'Homebrew formula and build recipe: https://github.com/Homebrew/homebrew-core/blob/HEAD/Formula/m/mupdf-tools.rb\n')
run('codesign', '--force', '--sign', '-', str(resources / 'mutool'))
run('codesign', '--force', '--sign', '-', str(app))
run('codesign', '--verify', '--strict', str(app))
print(app)

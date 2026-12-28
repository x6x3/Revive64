import json
import plistlib
import shutil
import sys
from pathlib import Path

SKIP = {'_CodeSignature', 'CodeResources', 'PkgInfo', 'ResourceRules.plist', 'SC_Info'}


def main(app, src, dst, sim):
    cfg = json.load(open(app + '/app.json'))
    src, dst = (Path(src), Path(dst))
    old = plistlib.load(open(src / 'Info.plist', 'rb'))
    exe = old['CFBundleExecutable']
    for p in src.iterdir():
        if p.name in SKIP or p.name in (exe, 'Info.plist'):
            continue
        if p.is_dir():
            shutil.copytree(p, dst / p.name, dirs_exist_ok=True)
        else:
            shutil.copy(p, dst / p.name)
    shutil.copy(src / exe, dst / 'game')
    w, h = cfg['view']
    o = ['LandscapeRight', 'LandscapeLeft'] if w > h else ['Portrait']
    ver = old.get('CFBundleVersion', '1.0')
    new = {
        'CFBundleExecutable': 'app',
        'CFBundleIdentifier': cfg['id'],
        'CFBundleName': cfg['name'],
        'CFBundleDisplayName': cfg['name'],
        'CFBundlePackageType': 'APPL',
        'CFBundleVersion': ver,
        'CFBundleShortVersionString': ver,
        'CFBundleSupportedPlatforms': ['iPhoneSimulator' if sim else 'iPhoneOS'],
        'CFBundleIconFiles': old.get('CFBundleIconFiles', []),
        'MinimumOSVersion': '16.0',
        'LSRequiresIPhoneOS': True,
        'UIDeviceFamily': [1, 2],
        'UILaunchScreen': {},
        'UIStatusBarHidden': True,
        'UIViewControllerBasedStatusBarAppearance': False,
        'UIRequiresFullScreen': True,
        'UISupportedInterfaceOrientations': ['UIInterfaceOrientation' + x for x in o],
    }
    plistlib.dump(new, open(dst / 'Info.plist', 'wb'))


main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == 'sim')

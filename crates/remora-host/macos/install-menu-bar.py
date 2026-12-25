#!/usr/bin/env python3
"""Build and install the Remora Host menu bar item for the current Mac user."""

import os
from pathlib import Path
import platform
import plistlib
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


LABEL = "dev.renner.remora-host.menu"
APP_NAME = "Remora Host Menu"
EXECUTABLE = "remora-host-menu"


def launchctl(*args, **kwargs):
    return subprocess.run(["/bin/launchctl", *args], check=True, **kwargs)


def is_loaded(service):
    return subprocess.run(["/bin/launchctl", "print", service],
                          capture_output=True).returncode == 0


def install():
    if sys.platform != "darwin" or os.getuid() == 0:
        raise SystemExit("Run this installer as the signed-in Mac user.")

    domain = f"gui/{os.getuid()}"
    service = f"{domain}/{LABEL}"
    launchctl("print", domain, stdout=subprocess.DEVNULL)

    home = Path.home()
    applications = home / "Applications"
    agents = home / "Library" / "LaunchAgents"
    applications.mkdir(exist_ok=True)
    agents.mkdir(parents=True, exist_ok=True)
    app = applications / f"{APP_NAME}.app"
    agent = agents / f"{LABEL}.plist"

    with TemporaryDirectory(prefix=".remora-host-menu-", dir=applications) as temporary:
        stage = Path(temporary)
        bundle = stage / app.name
        binary = bundle / "Contents" / "MacOS" / EXECUTABLE
        binary.parent.mkdir(parents=True)
        (bundle / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": LABEL,
            "CFBundleName": APP_NAME,
            "CFBundleExecutable": EXECUTABLE,
            "CFBundlePackageType": "APPL",
            "CFBundleVersion": "1",
            "LSMinimumSystemVersion": "12.3",
            "LSUIElement": True,
        }))
        subprocess.run([
            "/usr/bin/xcrun", "swiftc", "-swift-version", "6", "-warnings-as-errors", "-O",
            "-target", f"{platform.machine()}-apple-macos12.3",
            str(Path(__file__).with_name("MenuBar.swift")),
            str(Path(__file__).with_name("HostServices.swift")),
            "-o", str(binary),
        ], check=True)
        subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(bundle)], check=True)
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(bundle)], check=True)

        job = stage / agent.name
        job.write_bytes(plistlib.dumps({
            "Label": LABEL,
            "LimitLoadToSessionType": "Aqua",
            "ProgramArguments": [str(app / "Contents" / "MacOS" / EXECUTABLE)],
            "RunAtLoad": True,
        }))
        loaded = is_loaded(service)
        reuse_job = loaded and agent.is_file() and agent.read_bytes() == job.read_bytes()
        if loaded and not reuse_job:
            launchctl("bootout", service)
            for _ in range(25):
                if not is_loaded(service):
                    break
                time.sleep(0.2)
            else:
                raise SystemExit("The previous menu bar LaunchAgent is still unloading.")

        backups = []
        installed = []
        try:
            for source, destination in [(bundle, app), (job, agent)]:
                if destination.exists():
                    backup = stage / f"previous-{destination.name}"
                    destination.rename(backup)
                    backups.append((backup, destination))
                source.rename(destination)
                installed.append((destination, source))
            if reuse_job:
                launchctl("kickstart", "-k", service)
            else:
                launchctl("bootstrap", domain, str(agent))
        except (OSError, subprocess.CalledProcessError):
            for destination, source in reversed(installed):
                destination.rename(source)
            for backup, destination in reversed(backups):
                backup.rename(destination)
            if reuse_job:
                launchctl("kickstart", "-k", service)
            elif loaded:
                launchctl("bootstrap", domain, str(agent))
            raise

    print(f"Installed {app} and enabled it at login.")


if __name__ == "__main__":
    install()

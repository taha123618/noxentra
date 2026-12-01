import platform
import shutil
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class OSInfo:
    system: str                    # "linux", "macos", "windows", "unknown"
    distro_id: str        = ""     # "kali", "ubuntu", "arch", "fedora", etc.
    distro_like: str      = ""     # "debian", "rhel", etc. (from ID_LIKE)
    distro_version: str   = ""     # "2024.1", "22.04", etc.
    pkg_manager: str      = ""     # "apt-get", "pacman", "dnf", "brew", etc.
    is_root: bool         = False
    home_dir: Path        = field(default_factory=Path.home)
    is_wsl: bool          = False  # Windows Subsystem for Linux
    arch: str             = ""     # "x86_64", "aarch64", "arm64"


def detect() -> OSInfo:
    """
    Fully detect the current OS, distro, and available package manager.
    Never asks the user — entirely automatic.
    """
    import os

    system_raw = platform.system()
    system = system_raw.lower()
    if system == "darwin":
        system = "macos"

    info = OSInfo(
        system  = system,
        is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False,
        home_dir = Path.home(),
        arch    = platform.machine(),
    )

    # ── Linux-specific ─────────────────────────────────────────────────────────
    if system == "linux":
        # Detect WSL
        try:
            info.is_wsl = "microsoft" in Path("/proc/version").read_text(
                encoding="utf-8", errors="replace").lower()
        except (FileNotFoundError, PermissionError):
            pass

        # Read /etc/os-release (standard on all modern distros)
        os_release: dict[str, str] = {}
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            try:
                for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
                    k, _, v = line.partition("=")
                    os_release[k.strip()] = v.strip().strip('"')
                break
            except FileNotFoundError:
                continue

        info.distro_id      = os_release.get("ID", "").lower()
        info.distro_like    = os_release.get("ID_LIKE", "").lower()
        info.distro_version = os_release.get("VERSION_ID", "")

    # ── Package manager detection (in priority order) ──────────────────────────
    # `choco` is the only name-based manager available on Windows (winget needs
    # package IDs, so it cannot take the catalog's plain package names).
    for mgr in ("apt-get", "pacman", "dnf", "zypper", "apk", "brew", "choco", "pkg"):
        if shutil.which(mgr):
            info.pkg_manager = mgr
            break

    return info


# Module-level singleton — computed once on import
CURRENT_OS: OSInfo = detect()


# ── Per-OS package manager commands ────────────────────────────────────────────
PACKAGE_INSTALL_CMDS: dict[str, str] = {
    "apt-get": "apt-get install -y {packages}",
    "pacman":  "pacman -S --noconfirm {packages}",
    "dnf":     "dnf install -y {packages}",
    "zypper":  "zypper install -y {packages}",
    "apk":     "apk add {packages}",
    "brew":    "brew install {packages}",
    "choco":   "choco install -y {packages}",
    "pkg":     "pkg install -y {packages}",
}

PACKAGE_UPDATE_CMDS: dict[str, str] = {
    "apt-get": "apt-get update -qq && apt-get upgrade -y",
    "pacman":  "pacman -Syu --noconfirm",
    "dnf":     "dnf upgrade -y",
    "zypper":  "zypper update -y",
    "apk":     "apk update && apk upgrade",
    "brew":    "brew update && brew upgrade",
    "choco":   "choco upgrade all -y",
    "pkg":     "pkg update && pkg upgrade -y",
}

# Core system packages needed per package manager
REQUIRED_PACKAGES: dict[str, list[str]] = {
    "apt-get": ["git", "python3-pip", "python3-venv", "curl", "wget",
                "ruby", "ruby-dev", "golang-go", "php", "default-jre-headless"],
    "pacman":  ["git", "python-pip", "curl", "wget",
                "ruby", "go", "php", "jre-openjdk-headless"],
    "dnf":     ["git", "python3-pip", "curl", "wget",
                "ruby", "golang", "php", "java-17-openjdk-headless"],
    "zypper":  ["git", "python3-pip", "curl", "wget", "ruby", "go", "php"],
    "brew":    ["git", "python3", "curl", "wget", "ruby", "go", "php"],
    "choco":   ["git", "python", "curl", "wget", "ruby", "golang", "php", "openjdk"],
    "pkg":     ["git", "python3", "py39-pip", "curl", "wget", "ruby", "go", "php83"],
}


def install_packages(packages: list[str], os_info: OSInfo | None = None) -> bool:
    """Install system packages using the detected package manager."""
    import shlex
    import subprocess
    if os_info is None:
        os_info = CURRENT_OS

    mgr = os_info.pkg_manager
    if mgr not in PACKAGE_INSTALL_CMDS:
        print(f"[warning] Unknown package manager. Install manually: {packages}")
        return False

    cmd_template = PACKAGE_INSTALL_CMDS[mgr]
    argv = shlex.split(cmd_template.replace("{packages}", "")) + list(packages)

    # Prepend privilege escalation only on Linux (brew on macOS doesn't need sudo)
    argv = priv_argv(argv, os_info=os_info) if os_info.system == "linux" else argv

    result = subprocess.run(argv, check=False)
    return result.returncode == 0


def priv_argv(argv: list[str], *, os_info: OSInfo | None = None) -> list[str]:
    """Prepend `PRIV_CMD` (`doas`/`sudo`) when non-root on non-macOS, else return `argv`."""
    import os

    info = os_info or CURRENT_OS
    # `os.geteuid` is POSIX-only (absent on Windows); default to non-root there.
    is_root = info.is_root or getattr(os, "geteuid", lambda: -1)() == 0
    # Windows has no sudo/doas: never prepend a privilege wrapper there.
    if info.system in ("macos", "windows") or is_root:
        return list(argv)
    from noxentra.constants import PRIV_CMD
    return [PRIV_CMD, *argv]
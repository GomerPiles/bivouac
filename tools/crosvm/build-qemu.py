"""Build only the Windows disk tool with the runtime's pinned Meson and LLVM."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile


def build(work: Path, archive: Path, jobs: str) -> None:
    source = work / archive.name.removesuffix(".tar.xz")
    output = work / "qemu-build"
    output.mkdir()
    # QEMU also ships symlinks for unrelated targets. Extract regular files
    # only so building the tool needs no Developer Mode or elevation.
    with tarfile.open(archive, "r|xz") as tar:
        tar.extractall(work, members=(m for m in tar if m.isfile()), filter="data")

    # The upstream bootstrap assumes MSYS Python's pyvenv/bin layout.
    # Use the build's pinned native Python tools and skip the symlink farm
    # for running a full emulator from its build directory.
    configure = source / "configure"
    text = configure.read_text(encoding="utf-8")
    start = text.index("# Create a Python virtual environment")
    end = text.index("# Probe for ninja", start)
    bootstrap = (
        "meson='python -m mesonbuild.mesonmain'\n"
        "python=python\n"
        'mkvenv="python $source_path/python/scripts/mkvenv.py"\n'
    )
    configure.write_text(text[:start] + bootstrap + text[end:], encoding="utf-8", newline="\n")
    meson = source / "meson.build"
    text = meson.read_text(encoding="utf-8")
    hook = "meson.add_postconf_script(find_program('scripts/symlink-install-tree.py'))"
    if text.count(hook) != 1:
        raise ValueError("unexpected QEMU install hook")
    meson.write_text(text.replace(hook, ""), encoding="utf-8", newline="\n")

    git = Path(shutil.which("git.exe")).parent.parent
    shell = git / "bin" / "bash.exe"
    ucrt = work / "packages" / "ucrt64"
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join(map(str, [
        Path(sys.executable).parent, ucrt / "bin", git / "usr" / "bin", env["PATH"]
    ]))
    env["PKG_CONFIG_LIBDIR"] = str(ucrt / "lib" / "pkgconfig")
    env["PKG_CONFIG_PATH"] = ""
    env["PYTHON"] = "python"
    env["PYTHONPATH"] = os.pathsep.join([str(source / "python"), str(work / "py")])
    subprocess.run([
        shell, "--noprofile", "--norc", "../" + source.name + "/configure",
        "--disable-download", "--disable-docs", "--disable-rust", "--disable-werror",
        "--disable-system", "--disable-user", "--disable-guest-agent", "--disable-plugins",
        "--disable-tcg", "--disable-debug-info", "--without-default-features",
        "--enable-tools", "--enable-zstd", "--enable-block-drv-whitelist-in-tools",
        "--block-drv-rw-whitelist=raw,qcow2,file", "--ninja=ninja",
        f"--extra-cflags=-ffile-prefix-map={work.as_posix()}=build",
        "--cc=" + env["CC"], "--cxx=" + env["CXX"],
    ], cwd=output, env=env, check=True)
    subprocess.run(["ninja", "-j", jobs, "qemu-img.exe"], cwd=output, env=env, check=True)
    subprocess.run(["llvm-strip", "-o", work / "stage" / "qemu" / "qemu-img.exe",
                    output / "qemu-img.exe"], check=True)


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])

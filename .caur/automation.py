#!/usr/bin/env python3
"""caur template 2.10.0 automation. Only this file and templates are generated.

Untrusted package shell code runs exclusively in disposable Arch containers.
Signing never invokes PKGBUILD code. Secrets are never passed to containers.
"""
import argparse
import contextlib
from collections import deque
import datetime
import functools
import fnmatch
import hashlib
import html
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import yaml

TARGET = os.environ.get("CAUR_TARGET_ARCH", os.uname().machine)
IMAGES = {"x86_64": "archlinux:base",
          "aarch64": "ghcr.io/merlos/archlinuxarm@sha256:9b1ca61fff766d10753c6733deea77f937cb082c5de1120dfd76756be7fdecc6"}
IMAGE = os.environ.get("CAUR_ARCH_IMAGE", IMAGES.get(TARGET, ""))
WORK = Path(".caur-work")
START = "<!-- caur:generated:start -->"
END = "<!-- caur:generated:end -->"
NAME = re.compile(r"^[a-z0-9][a-z0-9@._+\-]*$")
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
SHA = re.compile(r"^[a-f0-9]{40}$")
FINGERPRINT = re.compile(r"^[A-F0-9]{40}$")


def architectures(config):
    return [config["repository"]["architecture"]] + config["repository"].get("additional_architectures", [])


def database_name(config, target):
    base = config["repository"]["database_name"]
    return base if target == "x86_64" else base + "-aarch64"


def package_targets(config, info):
    return [target for target in architectures(config)
            if target in info["architectures"] or "any" in info["architectures"]]


def build_target(config, entry):
    targets = package_targets(config, entry["_info"])
    # Architecture-independent artifacts have a single producer to avoid collisions.
    return TARGET in targets and ("any" not in entry["_info"]["architectures"] or TARGET == targets[0])


def update_target(config, entry):
    targets = package_targets(config, entry["_info"])
    return bool(targets) and TARGET == targets[0]


def artifact_architecture(info, target):
    return "any" if "any" in info["architectures"] else target


def fail(message):
    raise RuntimeError(message)


def safe_diagnostic(message):
    for name, value in os.environ.items():
        if value and any(part in name.upper() for part in
                         ("TOKEN", "PASSWORD", "PASSPHRASE", "SECRET", "PRIVATE_KEY")):
            message = message.replace(value, "[REDACTED]")
    for pattern in (r"(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)",
                    r"""(?i)(?:authorization|password|passphrase|token|secret)["']?\s*[:=].*""",
                    r"https?://[^/\s@]+@"):
        message = re.sub(pattern, "[REDACTED]", message)
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in message)


def progress(message):
    # stdout remains reserved for inspect/archive-discover JSON responses.
    if os.environ.get("CAUR_PROGRESS") == "1":
        print(f"  {safe_diagnostic(message)}", file=sys.stderr, flush=True)


def streamed_run(args, *, cwd=None, env=None, input=None, stream_stdout=True):
    """Stream explicitly allowed, non-secret subprocess diagnostics.

    Drain both pipes concurrently, preserve stdout for metadata callers, bound
    diagnostic buffers, and retain the existing 30-minute timeout.
    """
    stdout, stderr = bytearray(), bytearray()
    buffers = {}
    discarded = set()
    with subprocess.Popen([str(a) for a in args], cwd=cwd, env=env,
                          stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            if input is not None:
                process.stdin.write(input.encode())
                process.stdin.close()
            deadline = time.monotonic() + 1800
            with selectors.DefaultSelector() as selector:
                for pipe in (process.stdout, process.stderr):
                    selector.register(pipe, selectors.EVENT_READ)
                    buffers[pipe] = bytearray()
                while selector.get_map():
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(args, 1800)
                    for key, _ in selector.select(timeout=0.1):
                        pipe = key.fileobj
                        data = os.read(pipe.fileno(), 4096)
                        if not data:
                            selector.unregister(pipe)
                            if buffers[pipe] and pipe not in discarded:
                                if pipe is not process.stdout or stream_stdout:
                                    progress(buffers[pipe].decode("utf-8", errors="replace"))
                            continue
                        if pipe is process.stdout:
                            stdout.extend(data)
                        else:
                            stderr.extend(data)
                            del stderr[:-6000]
                        # CR-delimited download progress is also a display line.
                        for byte in data:
                            if byte in (10, 13):
                                if buffers[pipe] and pipe not in discarded:
                                    if pipe is not process.stdout or stream_stdout:
                                        progress(buffers[pipe].decode("utf-8", errors="replace"))
                                buffers[pipe].clear()
                                discarded.discard(pipe)
                            elif pipe not in discarded:
                                buffers[pipe].append(byte)
                                if len(buffers[pipe]) > 8192:
                                    # Never display fragments of oversized lines;
                                    # a credential could straddle the boundary.
                                    buffers[pipe].clear()
                                    discarded.add(pipe)
            return subprocess.CompletedProcess(args, process.wait(timeout=max(
                0.001, deadline - time.monotonic())),
                stdout.decode("utf-8", errors="replace"),
                stderr.decode("utf-8", errors="replace"))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def run(args, *, cwd=None, env=None, input=None, secret=False):
    try:
        program = Path(str(args[0])).name
        if (not secret and input is None and program in ("docker", "git")
                and os.environ.get("CAUR_PROGRESS") == "1"
                and os.environ.get("CAUR_VERBOSE") == "1"):
            # Git stdout is frequently machine-readable. Its sanitized stderr
            # remains useful, while Docker's isolated build output may be shown.
            result = streamed_run(args, cwd=cwd, env=env, input=input,
                                  stream_stdout=program == "docker")
        else:
            result = subprocess.run([str(a) for a in args], cwd=cwd, env=env, input=input,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                    timeout=1800)
    except subprocess.TimeoutExpired:
        fail(f"{args[0]} operation timed out; inspect the isolated build logs and retry")
    if result.returncode:
        detail = ("credential diagnostics suppressed" if secret else
                  "rerun the caur command with --verbose for sanitized diagnostics"
                  if os.environ.get("CAUR_PROGRESS") == "1" and os.environ.get("CAUR_VERBOSE") != "1"
                  else "see sanitized verbose output above"
                  if str(args[0]) == "docker" and os.environ.get("CAUR_PROGRESS") == "1"
                  else safe_diagnostic(result.stderr)[-6000:])
        fail(f"{args[0]} operation failed: {detail}")
    return result.stdout


def regular(path):
    path = Path(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        fail(f"{path} must be a regular file, not a symlink or special file")
    return path


def safe_filename(value):
    if not isinstance(value, str) or not value or Path(value).name != value or value in (".", ".."):
        fail(f"unsafe artifact filename: {value!r}")
    if not re.fullmatch(r"[A-Za-z0-9@._+\-]+", value):
        fail(f"unsupported artifact filename: {value!r}")
    return value


def read_json(path):
    return json.loads(regular(path).read_text())


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


class UniqueLoader(yaml.SafeLoader):
    pass


def unique_mapping(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            fail(f"duplicate YAML field {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def document(path, fields, optional=(), versions=(1,)):
    value = yaml.load(regular(path).read_text(), Loader=UniqueLoader)
    exact(value, fields, optional)
    if type(value.get("schema_version")) is not int or value["schema_version"] not in versions:
        fail(f"{path}: unsupported independent schema_version; install a compatible caur")
    return value


def exact(value, fields, optional=()):
    if not isinstance(value, dict) or set(fields) - value.keys() or value.keys() - set(fields) - set(optional):
        fail(f"invalid schema: expected {fields}, optional {optional}")


def boolean(value, field):
    if type(value) is not bool:
        fail(f"{field} must be a boolean")


def version(value):
    if not isinstance(value, str) or not value or re.search(r"[\s/:\-\x00-\x1f\x7f]", value):
        fail(f"invalid Arch pkgver {value!r}; update manually")
    return value


def slug(value):
    parts = value.split("/") if isinstance(value, str) else []
    if len(parts) != 2 or not OWNER.fullmatch(parts[0]) or not REPO.fullmatch(parts[1]):
        fail("source repository must be owner/repository on public GitHub")
    return value


def pages_location(value, *, api=False):
    if not isinstance(value, str):
        fail("Pages URL must be a string")
    if value.startswith("https://"):
        location = value[8:]
    elif api and value.startswith("http://"):
        location = value[7:]
    else:
        fail("Pages URL must use HTTPS")
    if api:
        location = location.rstrip("/")
    match = re.fullmatch(r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)((?:/[A-Za-z0-9._~\-]+)*)", location)
    if not match:
        fail("Pages URL requires a DNS hostname and optional safe path, without credentials, ports, query, fragment, encoded paths or trailing slash")
    host, path = match[1].lower(), match[2]
    if (len(value) > 2048 or len(host) > 253 or
            not any("a" <= c <= "z" for c in host.rsplit(".", 1)[-1]) or
            any(p in (".", "..") for p in path.split("/"))):
        fail("invalid Pages hostname or path")
    return host + path


def validate_pages_url(value, owner, repository):
    location = pages_location(value)
    host = location.split("/", 1)[0]
    expected = f"{owner.lower()}.github.io/{repository}"
    if (host == "github.io" or host.endswith(".github.io")) and location != expected:
        fail(f"standard GitHub Pages URL must match https://{expected}; use the verified custom domain otherwise")


def pattern(value):
    if not isinstance(value, str) or not value.startswith("^") or not value.endswith("$"):
        fail("version_pattern must be anchored")
    result = re.compile(value)
    if result.groups != 1 or result.groupindex != {"version": 1}:
        fail("version_pattern needs exactly one named version capture, and no other captures")
    return result


def srcinfo(text):
    fields = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if " = " not in line:
            fail("malformed .SRCINFO")
        key, value = line.split(" = ", 1)
        fields.setdefault(key, []).append(value)
    def one(key):
        values = fields.get(key, [])
        if len(values) != 1 or not values[0]:
            fail(f".SRCINFO requires exactly one {key}")
        return values[0]
    name = one("pkgname")
    if not NAME.fullmatch(name) or one("pkgbase") != name or "epoch" in fields:
        fail("only one package, matching pkgbase, without epoch is supported")
    ver = version(one("pkgver"))
    rel = one("pkgrel")
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", rel):
        fail("pkgrel must be numeric")
    arches = fields.get("arch", [])
    if any(not re.fullmatch(r"[a-z0-9][a-z0-9_]*", arch) for arch in arches):
        fail("invalid architecture declaration")
    if not any(arch in ("any", "x86_64", "aarch64") for arch in arches):
        fail("package must support x86_64, aarch64 or declare arch=any")
    if not fields.get("license") or any(not v for v in fields["license"]):
        fail("licenses are required")
    sources = [v for k, values in fields.items() if k == "source" or k.startswith("source_") for v in values]
    sums = [v for k, values in fields.items() if "sums" in k for v in values]
    if not sources or not sums or "SKIP" in sums:
        fail("declared sources and non-SKIP integrity checksums are required")
    if any(re.search(r"(?:git|svn|hg|bzr)\+", s) for s in sources):
        fail("VCS sources are unsupported")
    dependencies = []
    for key in ("depends", "makedepends", "checkdepends", "optdepends"):
        for dep in fields.get(key, []) + fields.get(key + "_x86_64", []) + fields.get(key + "_aarch64", []):
            if not re.fullmatch(r"[a-z0-9][a-z0-9@._+\-]*(?:[<>=]+[^\s]+)?(?:: .+)?", dep):
                fail(f"invalid dependency declaration {dep!r}")
        if key != "optdepends":
            dependencies.extend(fields.get(key, []) + fields.get(key + "_" + TARGET, []))
    return {"name": name, "version": ver, "pkgrel": rel, "full_version": f"{ver}-{rel}",
            "description": one("pkgdesc"), "architectures": arches, "licenses": fields["license"],
            "dependencies": sorted(set(dependencies)), "fields": fields}


def literal(text, key):
    if len(re.findall(rf"(?m)^\s*{key}\s*=", text)) != 1:
        fail(f"PKGBUILD needs exactly one {key} assignment")
    match = re.search(rf"""(?m)^\s*{key}\s*=\s*(?:'([^'\n]*)'|"([^"\n]*)"|([A-Za-z0-9@._+\-]+))\s*(?:#.*)?$""", text)
    if not match:
        fail(f"computed or ambiguous {key}; update manually")
    value = next(v for v in match.groups() if v is not None)
    if "$" in value or "`" in value:
        fail(f"computed {key}; update manually")
    return value


def subset(text, info):
    if literal(text, "pkgname") != info["name"] or literal(text, "pkgver") != info["version"]:
        fail("PKGBUILD name/version differs from metadata")
    if literal(text, "pkgrel") != info["pkgrel"]:
        fail("PKGBUILD pkgrel differs from .SRCINFO")
    if re.search(r"(?m)^\s*(?:epoch\s*=|(?:function\s+)?pkgver\s*(?:\(\s*\))?\s*\{)", text):
        fail("epoch and dynamic pkgver() are unsupported")
    arrays = re.findall(r"(?ms)^\s*source(?:_x86_64|_aarch64)?\s*=\s*\((.*?)\)", text)
    if not arrays:
        fail("standard source arrays are required")
    for body in arrays:
        if "$(" in body or "`" in body or not re.search(r"\$pkgver|\$\{pkgver\}", body):
            fail("sources must deterministically derive URLs from pkgver")
        for token in body.split():
            if "://" in token and not re.search(r"\$pkgver|\$\{pkgver\}", token):
                fail("each remote source must derive its version from pkgver; update manually")


def load():
    metadata = document(".caur.yaml", ("schema_version", "template_version", "created_by", "last_upgraded_by"))
    if metadata["template_version"] not in ("1.0.0", "1.1.0", "2.0.0", "2.1.0", "2.2.0", "2.3.0", "2.4.0", "2.4.1", "2.5.0", "2.6.0", "2.7.0", "2.8.0", "2.9.0", "2.10.0"):
        fail("unsupported template; run caur upgrade with a compatible CLI")
    for key in ("created_by", "last_upgraded_by"):
        if not isinstance(metadata[key], str) or not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.+-]+)?", metadata[key]):
            fail(f"{key} must be a semantic version")
    config = document("repository.yaml", ("schema_version", "github", "repository", "updates", "retention", "signing"), ("website",), (1, 2, 3))
    if config["schema_version"] == 3 and metadata["template_version"] not in ("2.9.0", "2.10.0"):
        fail("repository schema 3 requires template 2.9.0")
    if config["schema_version"] == 1:
        if "website" in config:
            fail("repository schema 1 does not support website settings")
    else:
        if "website" not in config:
            fail("repository schema 2 requires website settings")
        exact(config["website"], ("style",))
        if config["website"]["style"] not in ("modern", "tui", "minimalist", "html"):
            fail("invalid website style")
    exact(config["github"], ("owner", "repository", "default_branch", "pages_url"))
    gh = config["github"]
    slug(f'{gh["owner"]}/{gh["repository"]}')
    run(["git", "check-ref-format", "--branch", gh["default_branch"]])
    validate_pages_url(gh["pages_url"], gh["owner"], gh["repository"])
    exact(config["repository"], ("database_name", "architecture"),
          ("additional_architectures",) if config["schema_version"] == 3 else ())
    additional = config["repository"].get("additional_architectures", [])
    if not isinstance(additional, list) or any(not isinstance(a, str) for a in additional):
        fail("additional_architectures must be a list of architecture names")
    targets = architectures(config)
    if (not REPO.fullmatch(config["repository"]["database_name"]) or
            any(a not in IMAGES for a in targets) or len(set(targets)) != len(targets) or
            (config["schema_version"] < 3 and targets != ["x86_64"])):
        fail("invalid database name or architecture")
    exact(config["updates"], ("schedule",))
    cron = config["updates"]["schedule"]
    if not isinstance(cron, str) or len(cron.split()) != 5 or not re.fullmatch(r"[0-9*/,\- ]+", cron):
        fail("schedule must be a five-field numeric cron expression")
    exact(config["retention"], ("versions_per_package", "warning_budget_bytes"))
    for key, minimum in (("versions_per_package", 2), ("warning_budget_bytes", 1)):
        if type(config["retention"][key]) is not int or config["retention"][key] < minimum:
            fail(f"invalid retention.{key}")
    exact(config["signing"], ("fingerprint", "public_key_file"))
    if not FINGERPRINT.fullmatch(config["signing"]["fingerprint"]) or config["signing"]["public_key_file"] != "repository-signing-key.asc":
        fail("invalid signing fingerprint or public key filename")
    regular(config["signing"]["public_key_file"])
    packages, names, sources = [], set(), set()
    for directory in sorted(Path("packages").iterdir()):
        if directory.name == ".gitkeep":
            regular(directory)
            continue
        if directory.is_symlink() or not directory.is_dir():
            fail(f"unexpected package path {directory}")
        entry = document(directory / "package.yaml", ("schema_version", "name", "source", "updates", "enabled"), ("purge", "build"), (1, 2, 3))
        if entry["schema_version"] == 3 and metadata["template_version"] not in ("2.0.0", "2.1.0", "2.2.0", "2.3.0", "2.4.0", "2.4.1", "2.5.0", "2.6.0", "2.7.0", "2.8.0", "2.9.0", "2.10.0"):
            fail("package schema 3 requires template 2.0.0; run caur upgrade")
        if "build" in entry and entry["schema_version"] != 3:
            fail("build settings require package schema 3 and template 2.0.0")
        build_network(entry)
        name = entry["name"]
        if not isinstance(name, str) or not NAME.fullmatch(name) or name != directory.name or name in names:
            fail("invalid, duplicate, or mismatched package name")
        names.add(name)
        exact(entry["source"], ("repository", "imported_revision", "pkgbuild_path"), ("release_archive",))
        source = entry["source"]
        if entry["schema_version"] != 3 and (entry["schema_version"] == 2) != ("release_archive" in source):
            fail("package schema 2 requires release_archive; checkout imports use schema 1")
        if "release_archive" in source:
            if metadata["template_version"] not in ("1.1.0", "2.0.0", "2.1.0", "2.2.0", "2.3.0", "2.4.0", "2.4.1", "2.5.0", "2.6.0", "2.7.0", "2.8.0", "2.9.0", "2.10.0"):
                fail("release-archive packages require template 1.1.0; run caur upgrade")
            archive_policy(source["release_archive"])
        slug(source["repository"])
        if source["repository"].lower() in sources:
            fail("duplicate source repository")
        sources.add(source["repository"].lower())
        if not SHA.fullmatch(source["imported_revision"]):
            fail("onboarding revision must be an immutable full commit SHA")
        relative = source["pkgbuild_path"]
        if (not isinstance(relative, str) or relative.startswith("/") or
                re.search(r"[\\\x00-\x1f\x7f-\x9f]", relative) or
                any(p in ("", ".", "..") for p in relative.split("/")) or Path(relative).name != "PKGBUILD"):
            fail("unsafe PKGBUILD provenance path")
        exact(entry["updates"], ("source", "version_pattern", "include_prereleases"))
        if entry["updates"]["source"] != "github-releases" or entry["updates"]["include_prereleases"] is not False:
            fail("only stable GitHub Releases are supported")
        pattern(entry["updates"]["version_pattern"])
        boolean(entry["enabled"], "enabled")
        boolean(entry.get("purge", False), "purge")
        if entry.get("purge") and entry["enabled"]:
            fail("purged packages cannot be enabled")
        info = srcinfo(regular(directory / ".SRCINFO").read_text())
        if info["name"] != name:
            fail("package directory, .SRCINFO, and package.yaml must match")
        subset(regular(directory / "PKGBUILD").read_text(), info)
        entry["_info"] = info
        if not package_targets(config, info):
            fail(f"{name}: package supports none of the configured repository architectures")
        entry["_path"] = directory
        packages.append(entry)
    return config, packages


def copy_regular_tree(source, destination):
    source, destination = Path(source), Path(destination)
    destination.mkdir()
    for path in source.rglob("*"):
        relative = path.relative_to(source)
        if any(p in (".git", "__pycache__") for p in relative.parts):
            continue
        if path.is_symlink():
            fail(f"untrusted definition contains symlink: {path}")
        target = destination / relative
        if path.is_dir():
            target.mkdir(exist_ok=True)
        else:
            regular(path)
            shutil.copyfile(path, target)
            target.chmod(path.stat().st_mode & 0o777)


def builder_identity_setup(uid, gid):
    if type(uid) is not int or type(gid) is not int or not 0 < uid < 4294967295 or not 0 <= gid < 4294967295:
        fail("Arch builds require a non-root host user with valid numeric UID/GID")
    # Bind-mounted workspaces already belong to the host user. Match that
    # identity instead of chowning /work (which breaks sticky-/tmp cleanup).
    return (f"(getent group {gid} >/dev/null || groupadd --gid {gid} builder) && "
            f"useradd --create-home --no-user-group --non-unique --uid {uid} --gid {gid} builder")


def initialize_arm_keyring(container):
    # The ARM image removes its local certification private key before shipping.
    # Stop keyring daemons first: a system upgrade replaces GnuPG binaries but
    # leaves the previous gpg-agent running. Scope this to the disposable keyring.
    # Restore trust without a tty; never relax signature or cryptographic policy.
    # GPG diagnostics stay hidden even when Docker verbose logging is enabled.
    progress("Initializing the isolated Arch Linux ARM package keyring...")
    run(["docker", "exec", container, "bash", "-euc",
         "gpgconf --homedir /etc/pacman.d/gnupg --kill all && "
         "pacman-key --init && pacman-key --populate archlinuxarm"], secret=True)


@contextlib.contextmanager
def arch(directory, *, network=True):
    """No HOME, Docker socket, token, signing key, or host checkout is mounted."""
    directory = Path(directory).resolve()
    identity = builder_identity_setup(os.getuid(), os.getgid())
    if TARGET not in IMAGES or os.uname().machine != TARGET:
        fail("native x86_64 or aarch64 runner required; target differs from host architecture")
    progress("Starting an isolated Arch container (the image may need downloading)...")
    container = run(["docker", "run", "-d", "--rm", "--cap-drop=ALL",
                     "--cap-add=CHOWN", "--cap-add=SETUID", "--cap-add=SETGID",
                     "--cap-add=DAC_OVERRIDE", "--cap-add=FOWNER",
                     "--security-opt=no-new-privileges", "--pids-limit=512", "--memory=6g",
                     "--cpus=2", "--network=bridge" if network else "--network=none",
                     "-v", f"{directory}:/work:rw", IMAGE, "sleep", "infinity"]).strip()
    try:
        if TARGET == "aarch64":
            initialize_arm_keyring(container)
        progress("Installing/updating Arch build dependencies; first setup can take several minutes...")
        run(["docker", "exec", container, "bash", "-euc",
             f'test "$(uname -m)" = {shlex.quote(TARGET)} && '
             "pacman -Syu --noconfirm --needed base-devel pacman-contrib python "
             f'&& source /etc/makepkg.conf && test "$CARCH" = {shlex.quote(TARGET)} '
             "&& " + identity + " && printf '\\nOPTIONS+=(!debug)\\n' >> /etc/makepkg.conf"])
        if TARGET == "aarch64":
            initialize_arm_keyring(container)
        yield container
    finally:
        # Cleanup errors must not replace the original failure.
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def exec_arch(container, script, *, user="builder"):
    return run(["docker", "exec", "--user", user, "--workdir", "/work", container,
                "bash", "-euc", script])


def inspect(directory):
    with tempfile.TemporaryDirectory(prefix="caur-inspect-") as temp:
        scratch = Path(temp) / "definition"
        progress("Copying definition files into isolated inspection staging...")
        copy_regular_tree(directory, scratch)
        with arch(scratch) as container:
            run(["docker", "network", "disconnect", "bridge", container])
            progress("Generating .SRCINFO offline with makepkg and validating the recipe...")
            text = exec_arch(container, "makepkg --printsrcinfo")
            info = srcinfo(text)
            subset(regular(scratch / "PKGBUILD").read_text(), info)
        return text


def asset_patterns(project):
    """Concrete defaults are persisted, not re-inferred during updates."""
    return [f"{project}-*-arch.src.tar.gz", f"{project}-*-arch-source.tar.gz",
            f"{project}-*-arch.tar.gz", f"{project}-*-arch-*.tar.gz",
            f"{project}-arch-*.tar.gz", "*-arch*.tar.gz"]


def validate_asset_patterns(patterns):
    # Deliberately small portable glob language, shared with Rust.
    if (not isinstance(patterns, list) or not 1 <= len(patterns) <= 32 or
            any(not isinstance(p, str) or not 1 <= len(p) <= 256 or
                not re.fullmatch(r"[A-Za-z0-9@._+*?\-]+", p) or
                "-arch" not in p or not p.endswith(".tar.gz") for p in patterns) or
            len(set(patterns)) != len(patterns)):
        fail("asset_patterns must be unique basename globs containing -arch and ending .tar.gz; use * and ?")
    return patterns


def archive_policy(value):
    exact(value, ("tag", "asset", "sha256", "asset_patterns"))
    if not isinstance(value["tag"], str) or not value["tag"] or re.search(r"[\s\x00-\x1f\x7f-\x9f]", value["tag"]):
        fail("invalid archive release tag")
    safe_filename(value["asset"])
    validate_asset_patterns(value["asset_patterns"])
    if (not fnmatch.fnmatchcase(value["asset"], "*-arch*.tar.gz") or
            not any(fnmatch.fnmatchcase(value["asset"], p) for p in value["asset_patterns"]) or
            not isinstance(value["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", value["sha256"])):
        fail("invalid archive asset or SHA256 provenance")


def release_assets(source, release):
    """Paginate separately: embedded GitHub release assets can be incomplete."""
    identifier = release.get("id")
    if type(identifier) is not int or identifier <= 0:
        fail("release has no valid immutable API id")
    result, page = [], 1
    while True:
        progress(f"Querying release asset metadata (page {page})...")
        batch = gh_api(f"repos/{source}/releases/{identifier}/assets?per_page=100&page={page}")
        if not isinstance(batch, list):
            fail("malformed release assets response")
        result.extend(batch)
        if len(batch) < 100:
            return result
        page += 1


def matching_assets(assets, patterns, selected=None):
    validate_asset_patterns(patterns)
    matches, seen = [], set()
    for asset in assets:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            fail("malformed release asset")
        name = asset["name"]
        if not fnmatch.fnmatchcase(name, "*-arch*.tar.gz"):
            continue
        safe_filename(name)
        ranks = [i for i, p in enumerate(patterns) if fnmatch.fnmatchcase(name, p)]
        if not ranks or (selected is not None and name != selected):
            continue
        if name in seen:
            fail(f"duplicate release asset name {name}; refuse ambiguous API data")
        seen.add(name)
        matches.append((min(ranks), name, asset))
    matches.sort(key=lambda row: (row[0], row[1]))
    if not matches:
        available = ", ".join(str(a.get("name")) for a in assets)
        fail(f"no Arch archive matches {patterns}, selection {selected!r}; available assets: {available}")
    if len(matches) > 16:
        fail("more than 16 matching archives; narrow --asset-pattern")
    return [row[2] for row in matches]


# Executed only in the disposable container; tests execute it against fixtures.
# No extractall: validate every header before manually writing regular files.
ARCHIVE_UNPACK = r'''
import pathlib, tarfile, shutil, sys
def unpack(source, destination):
    destination = pathlib.Path(destination)
    with tarfile.open(source, "r:gz") as archive:
        members, names, total = [], {}, 0
        for item in archive:
            parts = item.name.split("/")
            if (item.name.startswith("/") or "\\" in item.name or
                    any(p == ".." for p in parts) or
                    any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in item.name)):
                raise RuntimeError("unsafe archive path: " + repr(item.name))
            parts = [p for p in parts if p not in ("", ".")]
            if not parts:
                if item.isdir():
                    continue
                raise RuntimeError("empty archive file path")
            name = "/".join(parts)
            if name in names or not (item.isfile() or item.isdir()):
                raise RuntimeError("duplicate path, link, or special archive member: " + name)
            total += item.size
            if len(members) >= 20000 or len(parts) > 32 or item.size < 0 or total > 1073741824:
                raise RuntimeError("archive exceeds file-count, depth, or expanded-size limit")
            names[name] = item.isdir()
            members.append((item, parts))
        for _, parts in members:
            for depth in range(1, len(parts)):
                if names.get("/".join(parts[:depth])) is False:
                    raise RuntimeError("archive file/directory collision")
        destination.mkdir()
        for item, parts in members:
            target = destination.joinpath(*parts)
            if item.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(item) as data, target.open("xb") as output:
                    shutil.copyfileobj(data, output)
                target.chmod(item.mode & 0o777)
if __name__ == "__main__":
    unpack(sys.argv[1], sys.argv[2])
'''


class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, newurl):
        if not newurl.startswith("https://"):
            fail("HTTPS fetch redirected to insecure transport")
        return super().redirect_request(request, response, code, message, headers, newurl)


def https_open(request, *, timeout=60):
    # Check every redirect hop, not just the final response URL.
    return urllib.request.build_opener(HTTPSOnlyRedirect()).open(request, timeout=timeout)


def fetch_archive(source, tag, asset):
    name = safe_filename(asset["name"])
    expected = f"https://github.com/{source}/releases/download/{urllib.parse.quote(tag, safe='')}/{name}"
    if asset.get("browser_download_url") != expected or asset.get("state") != "uploaded":
        fail(f"invalid or unfinished upstream asset {name}")
    size = asset.get("size")
    if type(size) is not int or not 0 < size <= 268435456:
        fail("archive exceeds 256 MiB download limit or has invalid size")
    request = urllib.request.Request(expected, headers={"User-Agent": "caur/1.1"})
    with https_open(request, timeout=60) as response:
        if not response.url.startswith("https://"):
            fail("archive redirected to insecure transport")
        data = response.read(size + 1)
    if len(data) != size:
        fail("archive size differs from GitHub metadata")
    digest = hashlib.sha256(data).hexdigest()
    if asset.get("digest") is not None and asset["digest"] != "sha256:" + digest:
        fail("archive SHA256 differs from GitHub asset digest")
    return data, digest


def discover_archives(source, destination, patterns, selected=None):
    slug(source)
    patterns = patterns or asset_patterns(source.split("/")[1])
    validate_asset_patterns(patterns)
    progress("Using asset patterns: " + ", ".join(patterns))
    releases, page = [], 1
    while True:
        progress(f"Querying stable GitHub Releases (page {page})...")
        batch = gh_api(f"repos/{source}/releases?per_page=100&page={page}")
        if not isinstance(batch, list):
            fail("malformed GitHub Releases response")
        releases.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    progress("Comparing release versions with Arch vercmp and selecting the newest stable release...")
    candidate = eligible_release(releases, "^v?(?P<version>.+)$", "0")
    if candidate is None:
        fail("upstream has no eligible stable release")
    release_version, release = candidate
    tag = release["tag_name"]
    progress(f"Selected stable release {tag}; looking for matching Arch assets...")
    assets = matching_assets(release_assets(source, release), patterns, selected)
    progress(f"Found {len(assets)} matching Arch archive(s).")
    destination = Path(destination)
    destination.mkdir()
    definitions, errors, inspected = [], [], 0
    # Expansion uses no host extraction and no package shell code.
    for index, asset in enumerate(assets):
        progress(f"Downloading archive {index + 1}/{len(assets)}: {asset['name']}...")
        data, digest = fetch_archive(source, tag, asset)
        progress(f"Downloaded {len(data):,} bytes; SHA256 integrity checks passed.")
        scratch = destination / str(index)
        scratch.mkdir()
        (scratch / "asset.tar.gz").write_bytes(data)
        with arch(scratch) as container:
            run(["docker", "network", "disconnect", "bridge", container])
            progress(f"Safely expanding {asset['name']} offline...")
            exec_arch(container, "python -c " + shlex.quote(ARCHIVE_UNPACK) + " asset.tar.gz expanded")
        expanded = scratch / "expanded"
        paths = sorted(expanded.rglob("PKGBUILD"))
        progress(f"Searching expanded archive: found {sum(not p.is_dir() for p in paths)} PKGBUILD candidate(s).")
        if not any(not path.is_dir() for path in paths):
            errors.append(f'{asset["name"]}: no regular PKGBUILD found')
        for path in paths:
            if path.is_dir():
                continue
            regular(path)
            if path.name != "PKGBUILD":
                continue
            relative = path.relative_to(expanded).as_posix()
            inspected += 1
            if inspected > 64:
                fail("more than 64 PKGBUILD candidates; narrow --asset-pattern or --asset")
            try:
                progress(f"Inspecting {asset['name']}:{relative}...")
                text = inspect(path.parent)
                info = srcinfo(text)
                if info["version"] != release_version:
                    fail("definition pkgver differs from release version")
                definitions.append({"directory": str(path.parent), "pkgbuild_path": relative,
                                    "srcinfo": text, "name": info["name"],
                                    "archive": {"tag": tag, "asset": asset["name"], "sha256": digest,
                                                "asset_patterns": patterns}})
                progress(f"Validated definition: {info['name']} {info['version']}.")
            except Exception as error:
                progress(f"Skipping unsupported definition {asset['name']}:{relative}.")
                errors.append(f'{asset["name"]}:{relative}: {error}')
    if not definitions:
        fail("no supported PKGBUILD found in matching archives; " + "; ".join(errors))
    progress(f"Resolved {len(definitions)} supported definition(s); recording the release commit...")
    return {"definitions": definitions, "warnings": errors,
            "revision": gh_api(f"repos/{source}/commits/{urllib.parse.quote(tag, safe='')}")["sha"]}


def require_update_archive(source, release, policy, pkgbuild_path):
    archive_policy(policy)
    assets = matching_assets(release_assets(source, release), policy["asset_patterns"])
    if len(assets) != 1:
        fail("multiple matching update archives; narrow the saved asset_patterns policy")
    # Do not import or execute this release's recipe. Managed PKGBUILD is authoritative.
    data, _ = fetch_archive(source, release["tag_name"], assets[0])
    with tempfile.TemporaryDirectory(prefix="caur-archive-layout-") as temp:
        scratch = Path(temp)
        (scratch / "asset.tar.gz").write_bytes(data)
        with arch(scratch) as container:
            run(["docker", "network", "disconnect", "bridge", container])
            exec_arch(container, "python -c " + shlex.quote(ARCHIVE_UNPACK) + " asset.tar.gz expanded")
        path = scratch / "expanded" / pkgbuild_path
        if not path.exists():
            fail(f"archive layout changed: {pkgbuild_path} is missing; review the new upstream layout")
        regular(path)
    return assets[0]


def archive_info(path):
    regular(path)
    # Never extract an untrusted package archive on the host.
    text = run(["bsdtar", "-xOf", str(path), ".PKGINFO"])
    if len(text) > 1024 * 1024:
        fail("oversized package metadata")
    fields = {}
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if " = " not in line:
            fail("malformed package archive metadata")
        key, value = line.split(" = ", 1)
        fields.setdefault(key, []).append(value)
    def one(key):
        values = fields.get(key, [])
        if len(values) != 1:
            fail(f"artifact needs exactly one {key}")
        return values[0]
    name, ver, architecture = one("pkgname"), one("pkgver"), one("arch")
    if not NAME.fullmatch(name) or architecture not in ("any", "x86_64", "aarch64") or ":" in ver:
        fail("unexpected artifact package metadata")
    safe_filename(path.name)
    expected = f"{name}-{ver}-{architecture}.pkg.tar.zst"
    if path.name != expected:
        fail(f"artifact filename mismatch: expected {expected}")
    return {"name": name, "version": ver, "architecture": architecture, "description": one("pkgdesc")}


def build_network(entry):
    """Normalize strict YAML booleans; unspecified stages have network access."""
    stages = ("prepare", "build", "package")
    settings = entry.get("build", {})
    exact(settings, (), ("network",))
    value = settings.get("network", True)
    if type(value) is bool:
        return dict.fromkeys(stages, value)
    exact(value, (), stages)
    for stage, enabled in value.items():
        boolean(enabled, f"build.network.{stage}")
    return {stage: value.get(stage, True) for stage in stages}


# The supervisor reserves stdout/stdin for a stage/ack protocol. All makepkg
# output goes to stderr. One makepkg invocation preserves shell state, check(),
# fakeroot, integrity verification and ordinary packaging semantics.
NETWORK_SUPERVISOR = r'''
import os, socket, subprocess, sys, threading
SOCKET = "/run/caur-network/socket/stages.sock"
if len(sys.argv) == 2:
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(SOCKET)
        client.sendall((sys.argv[1] + "\n").encode())
        if client.makefile("rb").readline(16) != b"ok\n":
            sys.exit("caur network transition failed")
    sys.exit(0)
with socket.socket(socket.AF_UNIX) as server:
    server.bind(SOCKET)
    os.chmod(SOCKET, 0o600)
    server.listen(1)
    child = subprocess.Popen(
        ["makepkg", "--config", "/run/caur-network/makepkg.conf",
         "--cleanbuild", "--noconfirm"],
        stdin=subprocess.DEVNULL, stdout=sys.stderr, stderr=sys.stderr)
    def relay():
        try:
            while True:
                connection, _ = server.accept()
                with connection:
                    stage = connection.makefile("rb").readline(32)
                    if stage not in (b"prepare\n", b"build\n", b"package\n"):
                        raise RuntimeError("invalid stage")
                    sys.stdout.buffer.write(stage)
                    sys.stdout.buffer.flush()
                    if sys.stdin.buffer.readline(16) != b"ok\n":
                        raise RuntimeError("network transition rejected")
                    connection.sendall(b"ok\n")
        except Exception:
            child.kill()
    threading.Thread(target=relay, daemon=True).start()
    sys.exit(child.wait())
'''

NETWORK_CONFIG = r'''
source /etc/makepkg.conf
# Keep caur's artifact format independent of the distribution default (ARM uses xz).
PKGEXT='.pkg.tar.zst'
# Keep makepkg's own error traps, logging and working-directory behavior.
declare -F run_function_safe >/dev/null || {
    echo "caur: unsupported makepkg stage API" >&2
    exit 1
}
eval "$(declare -f run_function_safe | sed '1s/run_function_safe/caur_run_function_safe/')"
run_function_safe() {
    case "$1" in
        prepare) python /run/caur-network/supervisor.py prepare ;;
        build|check) python /run/caur-network/supervisor.py build ;;
        package|package_*) python /run/caur-network/supervisor.py package ;;
    esac || return
    caur_run_function_safe "$@"
}
'''


def network_build(container, policy):
    # Root-owned helpers live outside the writable package mount. The socket is
    # builder-owned; no Docker socket or privileged network control is exposed.
    exec_arch(container, "install -d -m 755 /run/caur-network && "
              "printf %s " + shlex.quote(NETWORK_SUPERVISOR) +
              " > /run/caur-network/supervisor.py && printf %s " +
              shlex.quote(NETWORK_CONFIG) + " > /run/caur-network/makepkg.conf && "
              "install -d -o builder -g $(id -g builder) -m 700 /run/caur-network/socket",
              user="root")
    # The parent directory is root-owned; only the socket subdirectory is writable.
    args = ["docker", "exec", "-i", "--user", "builder", "--workdir", "/work",
            container, "python", "/run/caur-network/supervisor.py"]
    connected, stage = True, "prepare"
    if not policy["prepare"]:
        run(["docker", "network", "disconnect", "bridge", container])
        connected = False
    diagnostics, diagnostic_size, lines = deque(), 0, {}
    verbose = os.environ.get("CAUR_VERBOSE") == "1"
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        deadline = time.monotonic() + 1800
        try:
            with selectors.DefaultSelector() as selector:
                for pipe in (process.stdout, process.stderr):
                    selector.register(pipe, selectors.EVENT_READ)
                    lines[pipe] = bytearray()
                discarded = False
                while selector.get_map():
                    if time.monotonic() >= deadline:
                        fail(f"{stage} stage timed out; inspect the isolated build logs")
                    for key, _ in selector.select(timeout=0.1):
                        pipe = key.fileobj
                        data = os.read(pipe.fileno(), 4096)
                        if not data:
                            selector.unregister(pipe)
                            if pipe is process.stdout and lines[pipe]:
                                fail("incomplete build network stage protocol")
                            if pipe is process.stderr and lines[pipe] and not discarded:
                                line = safe_diagnostic(lines[pipe].decode(errors="replace"))
                                diagnostics.append(line)
                                diagnostic_size += len(line.encode()) + 1
                                while diagnostic_size > 65536:
                                    diagnostic_size -= len(diagnostics.popleft().encode()) + 1
                                if verbose:
                                    progress(line)
                            continue
                        for byte in data:
                            if byte == 10 or (pipe is process.stderr and byte == 13):
                                line = lines[pipe].decode(errors="replace")
                                lines[pipe].clear()
                                if pipe is process.stdout:
                                    if line not in policy:
                                        fail("invalid build network stage protocol")
                                    stage = line
                                    enabled = policy[stage]
                                    progress(f"{stage} stage: network {'enabled' if enabled else 'disabled'}")
                                    if enabled != connected:
                                        run(["docker", "network", "connect" if enabled else "disconnect",
                                             "bridge", container])
                                        connected = enabled
                                    process.stdin.write(b"ok\n")
                                    process.stdin.flush()
                                else:
                                    if not discarded and line:
                                        line = safe_diagnostic(line)
                                        diagnostics.append(line)
                                        diagnostic_size += len(line.encode()) + 1
                                        while diagnostic_size > 65536:
                                            diagnostic_size -= len(diagnostics.popleft().encode()) + 1
                                        if verbose:
                                            progress(line)
                                    discarded = False
                            elif pipe is process.stdout:
                                lines[pipe].append(byte)
                                if len(lines[pipe]) > 32:
                                    fail("oversized build network stage protocol")
                            elif not discarded:
                                lines[pipe].append(byte)
                                if len(lines[pipe]) > 8192:
                                    lines[pipe].clear()
                                    discarded = True
            status = process.wait(timeout=max(0.001, deadline - time.monotonic()))
            if status:
                enabled = policy[stage]
                hint = ("" if enabled else
                        f" Networking was disabled; if downloads are intentional, set "
                        f"build.network.{stage}: true in package schema 3. No automatic retry.")
                # Sanitize individual bounded lines, never fragments of huge lines.
                detail = "\n".join(diagnostics)[-6000:]
                fail(f"{stage} stage failed (network {'enabled' if enabled else 'disabled'})."
                     f"{hint}\n{detail}")
        except subprocess.TimeoutExpired:
            fail(f"{stage} stage timed out; inspect the isolated build logs")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def build(entry, output, *, update=False):
    policy = build_network(entry)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="caur-build-") as temp:
        scratch = Path(temp) / "definition"
        copy_regular_tree(entry["_path"], scratch)
        with arch(scratch) as container:
            if update:
                exec_arch(container, "updpkgsums")
            run(["docker", "network", "disconnect", "bridge", container])
            text = exec_arch(container, "makepkg --printsrcinfo")
            run(["docker", "network", "connect", "bridge", container])
            info = srcinfo(text)
            subset(regular(scratch / "PKGBUILD").read_text(), info)
            if TARGET not in info["architectures"] and "any" not in info["architectures"]:
                fail(f"{entry['name']}: package does not support build target {TARGET}")
            if not update and text != regular(entry["_path"] / ".SRCINFO").read_text():
                fail(f'{entry["name"]}: .SRCINFO differs from isolated makepkg output; regenerate it')
            if info["name"] != entry["name"]:
                fail("unexpected output package")
            dependencies = [dep for dep in info["dependencies"] if not dep.startswith(info["name"] + "=")]
            if dependencies:
                exec_arch(container, "pacman -S --noconfirm --needed -- " +
                          " ".join(shlex.quote(dep) for dep in dependencies), user="root")
            exec_arch(container, "makepkg --verifysource --noconfirm")
            progress("Build network: " + ", ".join(
                f"{stage}={'enabled' if enabled else 'disabled'}" for stage, enabled in policy.items()))
            network_build(container, policy)
            artifacts = list(scratch.glob("*.pkg.tar.zst"))
            if len(artifacts) != 1:
                fail("clean build must produce exactly one supported package")
            artifact = regular(artifacts[0])
            metadata = archive_info(artifact)
            if (metadata["name"] != info["name"] or metadata["version"] != info["full_version"] or
                    metadata["architecture"] not in info["architectures"] or
                    metadata["architecture"] != artifact_architecture(info, TARGET)):
                fail("built artifact metadata differs from validated .SRCINFO")
            shutil.copyfile(artifact, output / artifact.name)
            if update:
                shutil.copyfile(regular(scratch / "PKGBUILD"), entry["_path"] / "PKGBUILD")
                (entry["_path"] / ".SRCINFO").write_text(text)
            return metadata


def installation(config):
    gh, db, signing = config["github"], config["repository"], config["signing"]
    if config["schema_version"] < 3:
        introduction = "Only x86_64 is supported."
        sections = f"```ini\n[{db['database_name']}]\nSigLevel = Required DatabaseRequired\nServer = {gh['pages_url']}\n```"
    else:
        introduction = ("Supported Linux architectures: " + ", ".join(architectures(config)) +
                        ". ARM64 requires Arch Linux ARM; macOS is not supported. Choose only the section matching `uname -m`.")
        sections = "\n\n".join(
            f"{target}:\n\n```ini\n[{database_name(config, target)}]\nSigLevel = Required DatabaseRequired\nServer = {gh['pages_url']}\n```"
            for target in architectures(config))
    return f"""{introduction} Obtain the expected full fingerprint through a separate maintainer-controlled channel. The download URL alone does not prove authenticity.

Expected fingerprint: `{signing['fingerprint']}`

```bash
curl --fail --silent --show-error --location \\
  --output /tmp/repository-signing-key.asc \\
  {gh['pages_url']}/repository-signing-key.asc
gpg --show-keys --with-fingerprint /tmp/repository-signing-key.asc
```

**STOP: manually compare the entire fingerprint with the independently obtained fingerprint. Do not continue if it differs.**

```bash
sudo pacman-key --add /tmp/repository-signing-key.asc
sudo pacman-key --finger '{signing['fingerprint']}'
```

**Manually compare the full fingerprint again before locally trusting it.**

```bash
sudo pacman-key --lsign-key '{signing['fingerprint']}'
rm /tmp/repository-signing-key.asc
```

Add to `/etc/pacman.conf`:

{sections}

```bash
sudo pacman -Syy
sudo pacman -S <package-name>
```

After this setup, `yay` and `paru` use the same binary repository through pacman. Never disable signature verification.
"""


def website_style(config):
    return config.get("website", {}).get("style", "modern")


def selected_style(config):
    return regular(Path("templates/styles") / f"{website_style(config)}.css").read_text()


def setup_script(config):
    template = regular("templates/setup.sh.tmpl").read_text()
    values = {"database": config["repository"]["database_name"],
              "architectures": " ".join(architectures(config)),
              "pages_url": config["github"]["pages_url"],
              "fingerprint": config["signing"]["fingerprint"]}
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", value)
    return template


def markdown_html(text):
    """Small, safe renderer for generated setup text; supports code and paragraphs."""
    output, paragraph, code = [], [], None
    def flush():
        if paragraph:
            escaped = html.escape(" ".join(paragraph))
            escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
            escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
            output.append(f"<p>{escaped}</p>")
            paragraph.clear()
    for line in text.splitlines():
        if line.startswith("```"):
            if code is None:
                flush()
                code = []
            else:
                output.append("<pre><code>" + html.escape("\n".join(code)) + "</code></pre>")
                code = None
        elif code is not None:
            code.append(line)
        elif not line.strip():
            flush()
        else:
            paragraph.append(line)
    flush()
    return "\n".join(output)


def readme_generated(config, packages):
    catalog = "".join(f'- `{p["name"]}` — [source](https://github.com/{p["source"]["repository"]}) '
                      '(reviewed definition; publication pending until a successful build)\n'
                      for p in packages if p["enabled"])
    catalog = catalog or "No enabled package definitions yet.\n"
    template = regular("templates/README.md.tmpl").read_text()
    return template.replace("{{setup}}", installation(config)).replace("{{catalog}}", catalog)


def check_docs(config, packages):
    text = regular("README.md").read_text()
    if text.count(START) != 1 or text.count(END) != 1 or text.index(START) > text.index(END):
        fail("README generated markers missing, ambiguous, or reversed")
    generated = text.split(START, 1)[1].split(END, 1)[0]
    if generated.strip() != readme_generated(config, packages).strip():
        fail("README generated content is stale; regenerate with caur package maintenance")
    for path in Path(".github/workflows").glob("*.yml"):
        text = regular(path).read_text()
        workflow = yaml.load(text, Loader=yaml.BaseLoader)
        if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
            fail(f"invalid workflow structure: {path}")
        for job in workflow["jobs"].values():
            if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
                fail(f"invalid workflow job: {path}")
        if "pull_request_target" in text:
            fail("pull_request_target must never execute package code with secrets")
        for action in re.findall(r"uses:\s*([^\s#]+)", text):
            if not re.fullmatch(r"[^@]+@[a-f0-9]{40}", action):
                fail(f"third-party action must use an immutable commit: {action}")
    template = regular("templates/index.html.tmpl").read_text()
    if template.lower().count("<script>") != 1 or template.lower().count("</script>") != 1 or re.search(r"<script\s+[^>]*src=", template, re.I):
        fail("catalog must contain exactly one reviewed inline progressive-enhancement script")
    regular("templates/setup.sh.tmpl")
    for style in ("modern", "tui", "minimalist", "html"):
        regular(Path("templates/styles") / f"{style}.css")


def validate(do_build, only_missing=False):
    progress("Loading repository and package configuration...")
    config, packages = load()
    progress("Validating generated documentation and workflow security...")
    check_docs(config, packages)
    progress("Verifying the committed public signing key and fingerprint...")
    with keyring(config):
        pass
    output = WORK / "build"
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "build-state.json", {"schema_version": 1, "packages": [p["name"] for p in packages if p["enabled"]]})
    if do_build and TARGET not in architectures(config):
        print(f"Skipped builds: {TARGET} is not configured. Configuration and public key validated.")
        return
    previous = fetch_previous(config, WORK / "build-previous") if only_missing else None
    for entry in packages:
        # Disabled definitions remain reviewed but do not build or update.
        if entry["enabled"] and (not do_build or build_target(config, entry)):
            progress(f'Validating enabled package {entry["name"]}...')
            if do_build:
                already_published = any(p["name"] == entry["name"] and p["version"] == entry["_info"]["full_version"]
                                        and p["architecture"] == artifact_architecture(entry["_info"], TARGET)
                                        for p in (previous or {}).get("packages", []))
                if already_published:
                    actual = inspect(entry["_path"])
                    if actual != regular(entry["_path"] / ".SRCINFO").read_text():
                        fail(f'{entry["name"]}: stale .SRCINFO')
                    print(f'{entry["name"]}: current version is already verified and published; no rebuild')
                else:
                    build(entry, output)
            else:
                actual = inspect(entry["_path"])
                if actual != regular(entry["_path"] / ".SRCINFO").read_text():
                    fail(f'{entry["name"]}: stale .SRCINFO')
        elif entry["enabled"] and do_build:
            print(f'{entry["name"]}: skipped on {TARGET}; unsupported target or architecture-independent artifact has another producer')
    if do_build:
        # Exercise repo-add and site assembly without exposing signing material.
        progress("Testing repository database and catalog assembly without signing...")
        with tempfile.TemporaryDirectory(prefix="caur-validate-db-") as temp:
            directory = Path(temp)
            for artifact in output.glob("*.pkg.tar.zst"):
                shutil.copyfile(regular(artifact), directory / artifact.name)
            database(config, directory)
            render_site(config, packages, directory, [])
    print("Validated schemas, documentation, metadata, and isolated builds." if do_build else
          "Validated schemas, documentation, and isolated metadata.")


def publication_candidates(packages, records):
    """Shared purge filtering for production publication and inexpensive PR tests."""
    purged = {entry["name"] for entry in packages if entry.get("purge")}
    return [record for record in records if record["name"] not in purged]


def pr_plan(base, packages):
    """Derive scope from Git, never from user-controlled PR labels or titles."""
    if not base or base == "0" * 40:
        return [p for p in packages if p["enabled"]], {}
    if not SHA.fullmatch(base):
        fail("PR validation requires an immutable base commit SHA")
    run(["git", "cat-file", "-e", f"{base}^{{commit}}"])
    changed = set(run(["git", "diff", "--name-only", "-z", base, "HEAD"]).split("\0")) - {""}
    old_files = set(run(["git", "ls-tree", "-r", "--name-only", "-z", base, "--", "packages"]).split("\0"))
    old = {}
    for path in sorted(old_files):
        if re.fullmatch(r"packages/[^/]+/package\.yaml", path):
            entry = yaml.safe_load(run(["git", "show", f"{base}:{path}"]))
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                fail("invalid package metadata on the PR base")
            old[entry["name"]] = entry
    current = {p["name"]: p for p in packages}
    if set(old) - set(current):
        fail("do not delete tracked package definitions; disable or purge explicitly")
    # Automation or publication/build workflow edits can affect every recipe.
    broad = any(path.startswith(".caur/") or path == "repository.yaml" or
                path in (".github/workflows/validate.yml", ".github/workflows/publish.yml")
                for path in changed)
    selected = []
    for entry in packages:
        prefix = f'packages/{entry["name"]}/'
        affected = broad or any(path.startswith(prefix) for path in changed)
        if affected and entry["enabled"]:
            selected.append(entry)
    return selected, old


def check_definition_site(config, metadata=None):
    """Check the committed definition preview, not the deployed package catalog."""
    metadata = metadata or document(".caur.yaml", ("schema_version", "template_version", "created_by", "last_upgraded_by"))
    escape = lambda value: html.escape(value, quote=True).replace("&#x27;", "&#39;")
    template = regular("templates/index.html.tmpl").read_text()
    expected = (template.replace("{{database}}", escape(config["repository"]["database_name"]))
                .replace("{{owner}}", escape(config["github"]["owner"]))
                .replace("{{pages_url}}", escape(config["github"]["pages_url"]))
                .replace("{{fingerprint}}", escape(config["signing"]["fingerprint"]))
                .replace("{{caur_version}}", escape(metadata["last_upgraded_by"]))
                .replace("{{template_version}}", escape(metadata["template_version"]))
                .replace("{{setup}}", "<pre>" + escape(installation(config)) + "</pre>")
                .replace("{{catalog}}", "<p>No packages published yet. Package definitions are not the published catalog.</p>")
                .replace("{{binary_inventory}}", '<details class="binary-inventory"><summary>Browse published binaries — 0 binaries, 0 B</summary><p>No package binaries are currently stored.</p></details>'))
    if regular("site/index.html").read_text() != expected:
        fail("generated definition website is stale")
    if json.loads(regular("site/packages.json").read_text()) != []:
        fail("definition preview must not claim packages are already published")
    if regular("site/setup.sh").read_text() != setup_script(config):
        fail("generated setup script is stale")
    if regular("site/style.css").read_text() != selected_style(config):
        fail("generated website stylesheet is stale")


def pr_validate(base):
    progress("Loading pull-request configuration and package definitions...")
    config, packages = load()
    progress("Validating generated documentation, workflows, and catalog preview...")
    check_docs(config, packages)
    check_definition_site(config)
    progress("Verifying the committed public signing key and fingerprint...")
    with keyring(config):
        pass  # Public-key fingerprint/expiry check only; no signing credentials.
    selected, old = pr_plan(base, packages)
    selected = [p for p in selected if build_target(config, p)]
    progress(f"Git diff selected {len(selected)} enabled package build(s) on {TARGET}.")
    # Exercise the exact production purge filter for multiple versions without
    # downloads, Docker, version comparisons, signing or deployment.
    records = [{"name": name, "version": version}
               for name in old for version in ("previous", "current")]
    kept = publication_candidates(packages, records)
    kept_names = {r["name"] for r in kept}
    for entry in packages:
        if entry["name"] in old:
            expected = not entry.get("purge", False)
            if (entry["name"] in kept_names) != expected:
                fail("publication selection does not match disable/purge metadata")
    expected_catalog = {p["name"] for p in packages if p["enabled"]}
    readme = regular("README.md").read_text().split(START, 1)[1].split(END, 1)[0]
    actual_catalog = set(re.findall(r"^- `([^`]+)` — \[source\]", readme, re.M))
    if actual_catalog != expected_catalog:
        fail("generated catalog does not match enabled packages")
    output = WORK / "build"
    output.mkdir(parents=True, exist_ok=True)
    for entry in selected:
        # build() verifies sources, compares regenerated .SRCINFO and inspects
        # returned package name/version/architecture. Never execute recipes here.
        progress(f'Building affected package {entry["name"]} in isolation...')
        build(entry, output)
    write_json(output / "build-state.json",
               {"schema_version": 1, "packages": [p["name"] for p in selected]})
    print(f"PR validation passed: configuration, documentation, public key and "
          f"publication selection; {len(selected)} affected package build(s). Nothing published.")


def compare(left, right):
    if shutil.which("vercmp"):
        result = run(["vercmp", left, right])
    else:
        # Ubuntu CI has no Arch vercmp binary; execute the official tooling in isolation.
        result = run(["docker", "run", "--rm", "--network=none", "--cap-drop=ALL",
                      "--security-opt=no-new-privileges", IMAGE, "vercmp", left, right])
    return int(result.strip())


def eligible_release(releases, expression, maintained, published=()):
    regex = pattern(expression)
    candidates = {}
    for release in releases:
        if not isinstance(release, dict):
            fail("malformed GitHub Releases response")
        if release.get("draft") is True or release.get("prerelease") is True:
            continue
        if type(release.get("draft")) is not bool or type(release.get("prerelease")) is not bool:
            fail("GitHub release missing eligibility fields")
        tag = release.get("tag_name")
        if not isinstance(tag, str):
            fail("release has no tag_name")
        match = regex.fullmatch(tag)
        if not match:
            fail(f"release tag {tag!r} does not match version policy; update manually")
        candidate = version(match.group("version"))
        if candidate in candidates and candidates[candidate]["tag_name"] != tag:
            fail(f"conflicting releases normalize to {candidate}")
        if not isinstance(release.get("published_at"), str) or not release.get("html_url"):
            fail(f"release {tag!r} missing publication timestamp or URL")
        candidates[candidate] = release
    ordered = sorted(candidates, key=functools.cmp_to_key(compare))
    for a, b in zip(ordered, ordered[1:]):
        if compare(a, b) == 0:
            fail(f"distinct release versions {a} and {b} compare equal")
        if candidates[a]["published_at"] > candidates[b]["published_at"]:
            fail(f"non-monotonic release data: {a} published after {b}; choose a manual update")
    newest = ordered[-1] if ordered else None
    known = [maintained] + list(published)
    if newest is None or any(compare(newest, old) <= 0 for old in known):
        return None
    return newest, candidates[newest]


def gh_api(endpoint, token=None):
    env = None
    if token:
        env = dict(os.environ, GH_TOKEN=token)
    return json.loads(run(["gh", "api", endpoint], env=env, secret=bool(token)))


def github_identity(config):
    gh = config["github"]
    target = f'{gh["owner"]}/{gh["repository"]}'
    run(["gh", "auth", "status"], secret=True)
    remote = run(["git", "remote", "get-url", "origin"]).strip().removesuffix(".git")
    if remote not in (f"https://github.com/{target}", f"git@github.com:{target}", f"ssh://git@github.com/{target}"):
        fail("Git remote differs from authoritative repository.yaml")
    value = gh_api(f"repos/{target}")
    if value.get("private") is not False or value.get("full_name", "").lower() != target.lower() or value.get("default_branch") != gh["default_branch"]:
        fail("GitHub repository identity, visibility, or default branch mismatch")
    return target


def download(url, *, accept_encoding="deflate"):
    if not url.startswith("https://"):
        fail("publication fetch must use HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": "caur/1.0",
                                                  "Accept-Encoding": accept_encoding,
                                                  "Cache-Control": "no-cache, no-store, max-age=0",
                                                  "Pragma": "no-cache"})
    try:
        with https_open(request, timeout=60) as response:
            if not response.url.startswith("https://"):
                fail("publication fetch redirected to insecure transport")
            if response.headers.get("Content-Encoding"):
                fail("publication fetch applied a content encoding; exact-byte verification unavailable")
            return response.read()
    except urllib.error.HTTPError:
        raise
    except (OSError, urllib.error.URLError) as error:
        fail(f"HTTPS fetch failed for {url}: {error}; retry after resolving network access")


def download_verified(urls, expected):
    for url in urls:
        for encoding in ("deflate", "identity", "br"):
            content = download(url, accept_encoding=encoding)
            if hashlib.sha256(content).hexdigest() == expected:
                return content
    fail("previous published file checksum mismatch after verified CDN variants")


def manifest(config, *, optional=False):
    url = config["github"]["pages_url"] + "/manifest.json"
    try:
        value = json.loads(download(url))
    except urllib.error.HTTPError as error:
        if error.code == 404 and optional:
            # A missing manifest is not proof of an empty repository: refuse if an index exists.
            try:
                download(config["github"]["pages_url"] + "/index.html")
            except urllib.error.HTTPError as index_error:
                if index_error.code == 404:
                    return None
                raise
            fail("site exists but manifest is missing; recover the previous verified artifact")
        fail(f"HTTPS manifest request failed: HTTP {error.code}; not an empty repository")
    return validate_manifest(config, value)


def validate_manifest(config, value):
    if (not isinstance(value, dict) or type(value.get("schema_version")) is not int or
            value.get("schema_version") not in (1, 2)):
        fail("invalid published manifest schema")
    targets = manifest_architectures(value)
    if value.get("fingerprint") != config["signing"]["fingerprint"] or value.get("database_name") != config["repository"]["database_name"]:
        fail("published manifest identity does not match configuration; explicit key rotation/recovery required")
    if not isinstance(value.get("files"), dict) or not isinstance(value.get("packages"), list):
        fail("published manifest missing files or packages")
    for name, checksum in value["files"].items():
        safe_filename(name)
        db = "(?:" + "|".join(re.escape(database_name(config, target)) for target in targets) + ")"
        allowed = (name in ("index.html", "packages.json", "repository-signing-key.asc", "setup.sh", "style.css") or
                   re.fullmatch(rf"{db}\.(?:db|files)(?:\.tar\.gz)?(?:\.sig)?", name) or
                   re.fullmatch(r"[a-z0-9][a-z0-9@._+\-]*\.pkg\.tar\.zst(?:\.sig)?", name))
        if not allowed:
            fail(f"previous publication includes unrelated file {name}; refuse to fetch it")
        if not isinstance(checksum, str) or not re.fullmatch(r"[a-f0-9]{64}", checksum):
            fail("invalid manifest checksum")
    return value


def manifest_architectures(value):
    if type(value.get("schema_version")) is not int:
        fail("invalid manifest schema")
    if value.get("schema_version") == 1:
        return ["x86_64"]
    targets = value.get("architectures")
    if (value.get("schema_version") != 2 or not isinstance(targets, list) or not targets or
            any(not isinstance(a, str) or a not in IMAGES for a in targets) or len(set(targets)) != len(targets)):
        fail("invalid manifest architectures")
    return targets


def updates():
    progress("Loading update policy and validating repository configuration...")
    config, packages = load()
    progress("Verifying GitHub repository identity and default branch...")
    github_identity(config)
    selected = os.environ.get("CAUR_SELECTED_PACKAGE", "")
    if selected and not any(p["name"] == selected and p["enabled"] for p in packages):
        fail(f"unknown or disabled selected package {selected!r}")
    output = WORK / "updates"
    output.mkdir(parents=True, exist_ok=True)
    progress("Fetching and verifying the currently published manifest when available...")
    previous = manifest(config, optional=True)
    plans = []
    failures = []
    for entry in packages:
        if not entry["enabled"] or not update_target(config, entry) or (selected and selected != entry["name"]):
            continue
        source = entry["source"]["repository"]
        try:
            progress(f'Checking {entry["name"]}: validating public upstream {source}...')
            if gh_api(f"repos/{source}").get("private") is not False:
                fail("upstream package-definition repository must remain public")
            releases = []
            page = 1
            while True:
                progress(f'Checking {entry["name"]}: loading GitHub Releases page {page}...')
                batch = gh_api(f"repos/{source}/releases?per_page=100&page={page}")
                if not isinstance(batch, list):
                    fail("malformed release API response")
                releases.extend(batch)
                if len(batch) < 100:
                    break
                page += 1
            published = [p["version"].rsplit("-", 1)[0] for p in (previous or {}).get("packages", [])
                         if p["name"] == entry["name"]]
            candidate = eligible_release(releases, entry["updates"]["version_pattern"], entry["_info"]["version"], published)
            if candidate is None:
                print(f'{entry["name"]}: no eligible newer release')
                continue
            new, release = candidate
            progress(f'Preparing {entry["name"]}: {entry["_info"]["version"]} → {new}...')
            if "release_archive" in entry["source"]:
                require_update_archive(source, release, entry["source"]["release_archive"],
                                       entry["source"]["pkgbuild_path"])
            old = entry["_info"]["version"]
            text = regular(entry["_path"] / "PKGBUILD").read_text()
            text, count = re.subn(r"(?m)^(\s*pkgver\s*=\s*).*$", lambda m: m[1] + shlex.quote(new), text)
            if count != 1:
                fail("ambiguous pkgver assignment")
            text, count = re.subn(r"(?m)^(\s*pkgrel\s*=\s*).*$", r"\g<1>1", text)
            if count != 1:
                fail("ambiguous pkgrel assignment")
            (entry["_path"] / "PKGBUILD").write_text(text)
            progress(f'Building and validating updated package {entry["name"]} in isolation...')
            build(entry, WORK / "update-build", update=True)
            destination = output / entry["name"]
            destination.mkdir()
            for name in ("PKGBUILD", ".SRCINFO"):
                shutil.copyfile(regular(entry["_path"] / name), destination / name)
            plans.append({"name": entry["name"], "old": old, "new": new,
                          "release": release["html_url"], "source": source})
            print(f'{entry["name"]}: prepared {old} → {new}; checksums, metadata and clean build passed')
        except Exception as error:
            message = safe_diagnostic(str(error))[-6000:]
            failures.append({"phase": "prepare", "package": entry["name"],
                             "source": source, "message": message})
            print(f'{entry["name"]}: update preparation failed: {message}', file=sys.stderr)
    progress("Writing validated update plans and sanitized failure records...")
    write_json(output / "plans.json", plans)
    write_failures(output / "failures.json", failures)
    if failures:
        print(f"Recorded {len(failures)} package update failure(s); valid updates will still proceed to review PRs",
              file=sys.stderr)


def validated_failures(path):
    value = read_json(path)
    exact(value, ("schema_version", "failures"))
    if value["schema_version"] != 1 or not isinstance(value["failures"], list):
        fail("invalid update failure artifact")
    seen = set()
    for item in value["failures"]:
        exact(item, ("phase", "package", "source", "message"))
        if item["phase"] not in ("prepare", "pull-request"):
            fail("invalid update failure phase")
        if not isinstance(item["package"], str) or not NAME.fullmatch(item["package"]):
            fail("invalid update failure package")
        slug(item["source"])
        if (item["phase"], item["package"]) in seen:
            fail("duplicate update failure record")
        seen.add((item["phase"], item["package"]))
        if (not isinstance(item["message"], str) or not item["message"] or
                item["message"] != safe_diagnostic(item["message"]) or len(item["message"].encode()) > 65536):
            fail("invalid update failure message")
    return value["failures"]


def write_failures(path, failures):
    write_json(path, {"schema_version": 1, "failures": failures})


def collect_updates():
    """Combine disjoint native preparation results, without executing definitions."""
    config, packages = load()
    package_map = {p["name"]: p for p in packages}
    output = WORK / "updates"
    output.mkdir(parents=True)
    plans, failures, seen = [], [], set()
    for target in IMAGES:
        source = WORK / "update-input" / f"caur-updates-{target}"
        batch = read_json(source / "plans.json")
        if not isinstance(batch, list):
            fail("invalid native update plans")
        for plan in batch:
            exact(plan, ("name", "old", "new", "release", "source"))
            name = plan["name"]
            if not isinstance(name, str) or not NAME.fullmatch(name) or name in seen:
                fail("duplicate or unsafe native update package")
            entry = package_map.get(name)
            targets = package_targets(config, entry["_info"]) if entry else []
            if not entry or not entry["enabled"] or not targets or target != targets[0]:
                fail("native update came from an unexpected architecture")
            seen.add(name)
            directory = output / name
            directory.mkdir()
            for filename in ("PKGBUILD", ".SRCINFO"):
                shutil.copyfile(regular(source / name / filename), directory / filename)
            plans.append(plan)
        for failure in validated_failures(source / "failures.json"):
            entry = package_map.get(failure["package"])
            targets = package_targets(config, entry["_info"]) if entry else []
            if (not entry or not entry["enabled"] or not targets or target != targets[0] or
                    failure["package"] in seen or failure["source"] != entry["source"]["repository"]):
                fail("unexpected native preparation failure")
            seen.add(failure["package"])
            failures.append(failure)
    write_json(output / "plans.json", plans)
    write_failures(output / "failures.json", failures)
    validated_update_plans(packages)


def validated_update_plans(packages):
    package_map = {entry["name"]: entry for entry in packages}
    plans = read_json(WORK / "updates/plans.json")
    if not isinstance(plans, list):
        fail("invalid update plans")
    seen = set()
    validated = []
    for plan in plans:
        exact(plan, ("name", "old", "new", "release", "source"))
        name = plan["name"]
        if name in seen:
            fail("duplicate prepared update package")
        seen.add(name)
        if name not in package_map or not package_map[name]["enabled"]:
            fail("prepared update names an unknown or disabled package")
        entry = package_map[name]
        if entry["source"]["repository"] != plan["source"] or entry["_info"]["version"] != plan["old"]:
            fail("prepared update source or maintained version mismatch")
        new = version(plan["new"])
        release_url = f'https://github.com/{plan["source"]}/releases/'
        if not isinstance(plan["release"], str) or not plan["release"].startswith(release_url):
            fail("invalid release URL")
        prepared = WORK / "updates" / name
        info = srcinfo(regular(prepared / ".SRCINFO").read_text())
        subset(regular(prepared / "PKGBUILD").read_text(), info)
        if info["name"] != name or info["version"] != new or info["pkgrel"] != "1":
            fail("prepared update metadata mismatch")
        validated.append((plan, entry, new, prepared))
    return validated


def update_pr_body(plan, new):
    return f"""## Version update

| | Version |
| --- | --- |
| Previous | `{plan['old']}` |
| Proposed | `{new}` |

**Upstream release:** {plan['release']}

## Changes

- Updated the literal `pkgver`.
- Reset the literal `pkgrel` to `1`.
- Refreshed source integrity checks.
- Regenerated `.SRCINFO`.

## Validation

- Metadata validation passed.
- A clean isolated Arch build passed on the package's preparation target.
- Required PR CI checks every configured architecture supported by the package before merge.

## Review and publication

- Review this diff and the required PR checks before merging.
- Publication occurs separately only after review and merge.
- Update preparation had no signing credentials.
"""


def open_prs():
    progress("Loading prepared updates and validating repository configuration...")
    config, packages = load()
    progress("Verifying GitHub repository identity and update credentials...")
    target = github_identity(config)
    token = os.environ.get("GH_TOKEN", "")
    if not token.startswith("github_pat_"):
        fail("missing repository-scoped fine-grained update PAT")
    failures_path = WORK / "updates/failures.json"
    progress("Validating the complete update artifact before using write credentials...")
    failures = validated_failures(failures_path)
    plans = validated_update_plans(packages)
    run(["git", "config", "user.name", "caur update automation"])
    run(["git", "config", "user.email", "caur@users.noreply.github.com"])
    base = config["github"]["default_branch"]
    base_commit = os.environ.get("GITHUB_SHA") or run(["git", "rev-parse", "HEAD"]).strip()
    if not SHA.fullmatch(base_commit):
        fail("invalid immutable update base commit")
    for plan, entry, new, prepared in plans:
        name = plan["name"]
        digest = hashlib.sha256(new.encode()).hexdigest()[:16]
        branch = f"caur/update/{name}/{digest}"
        try:
            progress(f"Preparing review branch for {name} {plan['old']} → {new}...")
            run(["git", "switch", "--detach", base_commit])
            run(["git", "switch", "-C", branch])
            # Never run code from the preparation artifact while the PAT is available.
            for filename in ("PKGBUILD", ".SRCINFO"):
                shutil.copyfile(regular(prepared / filename), entry["_path"] / filename)
            run(["git", "add", "--", str(entry["_path"] / "PKGBUILD"), str(entry["_path"] / ".SRCINFO")])
            run(["git", "commit", "-m", f"Update {name} to {new}"])
            # Askpass reads the inherited token; it never puts the token in an argv or remote URL.
            with tempfile.TemporaryDirectory(prefix="caur-askpass-") as temp:
                helper = Path(temp) / "askpass"
                helper.write_text('#!/bin/sh\ncase "$1" in *Username*) printf "%s\\n" x-access-token;; *) printf "%s\\n" "$GH_TOKEN";; esac\n')
                helper.chmod(0o700)
                env = dict(os.environ, GIT_ASKPASS=str(helper), GIT_TERMINAL_PROMPT="0")
                existing = gh_api(f"repos/{target}/git/ref/heads/{urllib.parse.quote(branch, safe='')}") if remote_branch_exists(target, branch) else None
                lease = f'--force-with-lease=refs/heads/{branch}:{existing["object"]["sha"]}' if existing else f"--force-with-lease=refs/heads/{branch}:"
                progress(f"Pushing the protected update branch for {name}...")
                run(["git", "-c", "credential.helper=", "push", lease, f"https://github.com/{target}.git",
                    f"HEAD:refs/heads/{branch}"], env=env, secret=True)
            title = f"Update {name}: {plan['old']} → {new}"
            body = update_pr_body(plan, new)
            existing = json.loads(run(["gh", "pr", "list", "--repo", target, "--head", branch, "--state", "open", "--json", "number"]))
            progress(f"{'Refreshing' if existing else 'Opening'} the reviewable pull request for {name}...")
            if existing:
                run(["gh", "pr", "edit", str(existing[0]["number"]), "--repo", target, "--title", title, "--body", body], secret=True)
            else:
                run(["gh", "pr", "create", "--repo", target, "--head", branch, "--base", base, "--title", title, "--body", body], secret=True)
            print(f"Opened/refreshed {target} pull request for {name} {new}")
        except Exception as error:
            message = safe_diagnostic(str(error))[-6000:]
            failures.append({"phase": "pull-request", "package": name,
                             "source": plan["source"], "message": message})
            write_failures(failures_path, failures)
            print(f"{name}: pull-request operation failed: {message}", file=sys.stderr)
            # Restore only the two paths this iteration may have changed so the
            # next independent update starts from the immutable workflow commit.
            try:
                run(["git", "restore", "--source", base_commit,
                     "--staged", "--worktree", "--", str(entry["_path"] / "PKGBUILD"),
                     str(entry["_path"] / ".SRCINFO")])
            except Exception as cleanup_error:
                print(f"{name}: cleanup failed; later update attempts will still run: "
                      f"{safe_diagnostic(str(cleanup_error))[-6000:]}", file=sys.stderr)
    progress("Restoring the immutable workflow checkout and recording final status...")
    run(["git", "switch", "--detach", base_commit])
    write_failures(failures_path, failures)


def workflow_escape(message):
    return message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def update_status():
    progress("Summarizing prepared updates and package-scoped failures...")
    _, packages = load()
    plans = validated_update_plans(packages)
    failures = validated_failures(WORK / "updates/failures.json")
    summary = ["## caur update check", "", f"Prepared updates: {len(plans)}", f"Failures: {len(failures)}"]
    if failures:
        summary.extend(["", "| Package | Phase | Failure |", "| --- | --- | --- |"])
        for item in failures:
            message = item["message"].replace("|", "\\|").replace("\n", " ")
            summary.append(f'| `{item["package"]}` | {item["phase"]} | {message} |')
            print(f'::error title=caur {item["phase"]} failed::{workflow_escape(item["package"] + ": " + item["message"])}')
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write("\n".join(summary) + "\n")
    print(f"Update check prepared {len(plans)} update(s) and recorded {len(failures)} failure(s)")
    if failures:
        fail("one or more package updates failed; successful update PRs were still processed")


def remote_branch_exists(target, branch):
    # Only a 404 is an absent branch; API/rate-limit errors remain failures.
    result = subprocess.run(["gh", "api", f"repos/{target}/git/ref/heads/{urllib.parse.quote(branch, safe='')}"],
                            capture_output=True, text=True)
    if result.returncode == 0:
        return True
    if "HTTP 404" in result.stderr:
        return False
    fail("could not inspect automation branch; verify token permissions and GitHub API availability")


@contextlib.contextmanager
def keyring(config, *, private=False):
    with tempfile.TemporaryDirectory(prefix="caur-keyring-") as temp:
        home = Path(temp)
        home.chmod(0o700)
        env = {k: v for k, v in os.environ.items() if k not in ("CAUR_SIGNING_KEY", "CAUR_SIGNING_PASSPHRASE", "GH_TOKEN", "GITHUB_TOKEN")}
        env["GNUPGHOME"] = str(home)
        run(["gpg", "--batch", "--import", str(regular(config["signing"]["public_key_file"]))], env=env)
        fingerprint = config["signing"]["fingerprint"]
        if private:
            material = os.environ.get("CAUR_SIGNING_KEY", "")
            if "BEGIN PGP PRIVATE KEY BLOCK" not in material:
                fail("missing armored private signing key in protected publication environment")
            run(["gpg", "--batch", "--import"], input=material, env=env, secret=True)
        listing = run(["gpg", "--batch", "--with-colons", "--list-secret-keys" if private else "--list-keys"], env=env)
        fingerprints = [line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")]
        if not fingerprints or fingerprints[0] != fingerprint:
            fail("imported key does not match the committed full signing fingerprint")
        primary_count = sum(line.startswith(("sec:", "pub:")) for line in listing.splitlines())
        if primary_count != 1:
            fail("signing material must contain exactly the expected primary key")
        has_signing = False
        for line in listing.splitlines():
            if not line.startswith(("sec:", "ssb:", "pub:", "sub:")):
                continue
            fields = line.split(":")
            expiry = int(fields[6] or "0")
            if fields[1] in ("r", "e") or (expiry and expiry <= time.time()):
                fail("signing key is revoked or expired; explicit rotation required")
            if expiry and expiry <= time.time() + 90 * 86400:
                print("::warning::Repository signing key expires within 90 days; plan rotation", file=sys.stderr)
            if "s" in fields[11]:
                has_signing = True
        if not has_signing:
            fail("key has no usable signing capability")
        yield env


def sign(path, config, env):
    regular(path)
    passphrase = os.environ.get("CAUR_SIGNING_PASSPHRASE", "")
    if not passphrase:
        fail("missing signing passphrase")
    run(["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
         "--local-user", config["signing"]["fingerprint"], "--output", str(path) + ".sig",
         "--detach-sign", str(path)], input=passphrase, env=env, secret=True)
    verify_signature(path, env)


def verify_signature(path, env):
    regular(path)
    regular(str(path) + ".sig")
    run(["gpg", "--batch", "--verify", str(path) + ".sig", str(path)], env=env)


def checksum(path):
    digest = hashlib.sha256()
    with regular(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def fetch_previous(config, destination):
    value = manifest(config, optional=True)
    if value is None:
        return None
    destination.mkdir(parents=True, exist_ok=True)
    for filename, expected in value["files"].items():
        safe_filename(filename)
        path = destination / filename
        sources = [filename]
        pairs = {}
        for target in manifest_architectures(value):
            name = database_name(config, target)
            for kind in ("db", "files"):
                for suffix in ("", ".sig"):
                    pairs[f"{name}.{kind}{suffix}"] = f"{name}.{kind}.tar.gz{suffix}"
        for alias, canonical in pairs.items():
            other = canonical if filename == alias else alias if filename == canonical else None
            if other and value["files"].get(other) == expected:
                sources.append(other)
        urls = [config["github"]["pages_url"] + "/" + urllib.parse.quote(source) for source in sources]
        path.write_bytes(download_verified(urls, expected))
        if checksum(path) != expected:
            fail(f"previous published file checksum mismatch: {filename}")
    write_json(destination / "manifest.json", value)
    verify_directory(config, destination)
    return value


def database(config, directory):
    for target in architectures(config):
        target_database(config, directory, target)


def target_database(config, directory, target):
    db = database_name(config, target)
    inspected = [(artifact, archive_info(artifact)) for artifact in directory.glob("*.pkg.tar.zst")]
    # repo-add replaces an entry as it iterates; feed versions oldest to newest
    # using Arch ordering, not filename sorting (1.10 must replace 1.9).
    def order(left, right):
        a, b = left[1], right[1]
        if a["name"] != b["name"]:
            return (a["name"] > b["name"]) - (a["name"] < b["name"])
        return compare(a["version"], b["version"])
    inspected.sort(key=functools.cmp_to_key(order))
    compatible = [(artifact, info) for artifact, info in inspected if info["architecture"] in (target, "any")]
    for left, right in zip(compatible, compatible[1:]):
        if left[1]["name"] == right[1]["name"] and compare(left[1]["version"], right[1]["version"]) == 0:
            fail(f"ambiguous compatible package versions for {target}: {left[0].name} and {right[0].name}; use distinct pkgrel values")
    artifacts = [artifact for artifact, _ in compatible]
    # repo-add runs without any private key or passphrase mounted/inherited.
    args = [f"{db}.db.tar.gz"] + [artifact.name for artifact in artifacts]
    with arch(directory) as container:
        if artifacts:
            exec_arch(container, "repo-add " + " ".join(shlex.quote(a) for a in args))
        else:
            # Empty canonical pacman db archives.
            exec_arch(container, f"mkdir empty && bsdtar -czf {shlex.quote(db + '.db.tar.gz')} -C empty . "
                      f"&& bsdtar -czf {shlex.quote(db + '.files.tar.gz')} -C empty . && rmdir empty")
    for kind in ("db", "files"):
        canonical = directory / f"{db}.{kind}.tar.gz"
        regular(canonical)
        alias = directory / f"{db}.{kind}"
        if alias.is_symlink() or alias.exists():
            alias.unlink()
        shutil.copyfile(canonical, alias)
    for path in directory.glob("*.old*"):
        if path.is_file() or path.is_symlink():
            path.unlink()


def retain(config, packages, records):
    by_name = {}
    for record in publication_candidates(packages, records):
        by_name.setdefault((record["name"], record.get("architecture", "x86_64")), []).append(record)
    result = []
    count = config["retention"]["versions_per_package"]
    for name, group in sorted(by_name.items()):
        group.sort(key=functools.cmp_to_key(lambda a, b: compare(a["version"], b["version"])), reverse=True)
        seen = set()
        for item in group:
            if item["version"] in seen:
                fail(f"duplicate published package version {name} {item['version']}")
            seen.add(item["version"])
        result.extend(group[:count])
    return result


def human_size(size):
    if size < 1024:
        return f"{size} B"
    value = float(size)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024
        if value < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}"


def render_site(config, packages, directory, records, metadata=None):
    metadata = metadata or document(".caur.yaml", ("schema_version", "template_version", "created_by", "last_upgraded_by"))
    enabled = {entry["name"] for entry in packages if entry["enabled"]}
    active = [record for record in records if record["name"] in enabled]
    def files(record):
        filename = html.escape(safe_filename(record["artifact_filename"]), quote=True)
        signature = html.escape(safe_filename(record["signature_filename"]), quote=True)
        return ('<details class="package-details"><summary>Package files and verification</summary><dl>'
                f'<div><dt>Package</dt><dd><a href="{filename}">{filename}</a></dd></div>'
                f'<div><dt>Signature</dt><dd><a href="{signature}">{signature}</a></dd></div>'
                f'<div><dt>SHA-256</dt><dd><code>{html.escape(record["checksum"])}</code></dd></div>'
                '</dl></details>')

    def published_time(record):
        published = datetime.datetime.fromisoformat(record["publication_time"])
        if published.tzinfo is None:
            fail("package publication time must include a timezone")
        exact = html.escape(record["publication_time"], quote=True)
        friendly = html.escape(published.astimezone(datetime.timezone.utc).strftime("%d %b %Y"))
        return f'<time datetime="{exact}" title="{exact}" data-relative>{friendly}</time>'

    def command_block(command, command_id):
        return (f'<div class="command package-command"><pre><code id="{command_id}">{html.escape(command)}</code></pre>'
                f'<button type="button" class="copy" data-copy-source="{command_id}" hidden>Copy'
                '<span class="copy-status" aria-live="polite"></span></button></div>')

    by_name = {}
    for record in active:
        by_name.setdefault((record["name"], record["architecture"]), []).append(record)
    cards = []
    for index, ((package_name, architecture), group) in enumerate(sorted(by_name.items())):
        group.sort(key=functools.cmp_to_key(lambda a, b: compare(a["version"], b["version"])), reverse=True)
        for left, right in zip(group, group[1:]):
            if compare(left["version"], right["version"]) == 0:
                fail(f"published versions of {package_name} compare equal: {left['version']} and {right['version']}")
        record = group[0]
        name = html.escape(package_name)
        target = architecture if architecture != "any" else architectures(config)[0]
        command = f'sudo pacman -S {database_name(config, target)}/{package_name}'
        if architecture == "any" and len(architectures(config)) > 1:
            command = f"sudo pacman -S {package_name}"
        older = []
        for number, old in enumerate(group[1:]):
            filename = safe_filename(old["artifact_filename"])
            url = config["github"]["pages_url"] + "/" + urllib.parse.quote(filename)
            older.append(
                f'<section class="older-version"><h4>Version {html.escape(old["version"])}</h4>'
                f'<p>{html.escape(old["architecture"])} · Published {published_time(old)}</p>'
                + command_block("sudo pacman -U " + shlex.quote(url), f"package-command-{index}-older-{number}")
                + files(old) + '</section>')
        history = ('<details class="older-versions"><summary>Older versions</summary>'
                   '<p>Before installing an older version, verify the repository signing key and ensure '
                   '<code>RemoteFileSigLevel = Required TrustedOnly</code> is effective in the '
                   '<code>[options]</code> section of <code>/etc/pacman.conf</code>. This affects all remote '
                   'package files. Stop if signature verification fails. Older versions are retained only '
                   'temporarily and a later system upgrade may replace them.</p>' + ''.join(older) + '</details>') if older else ''
        cards.append(
            f'<article class="package-card"><header><div><h3>{name}</h3>'
            f'<p>{html.escape(record["description"])}</p></div>'
            f'<p class="package-version"><span>Latest: {html.escape(record["version"])}</span> '
            f'<span>{html.escape(record["architecture"])}</span></p></header>'
            f'<dl class="package-summary"><div><dt>Published</dt><dd>{published_time(record)}</dd></div>'
            f'<div><dt>Source</dt><dd><a href="https://github.com/{html.escape(slug(record["source_repository"]), quote=True)}">'
            f'{html.escape(record["source_repository"])}</a></dd></div></dl>'
            '<p>Install the latest version from this repository:</p>'
            + command_block(command, f"package-command-{index}") + files(record) + history + '</article>')
    catalog = ('<div class="package-grid" aria-label="Verified published packages">' +
               "".join(cards) + "</div>") if cards else "<p>No enabled packages published yet.</p>"
    binary_rows = []
    binary_total = 0
    for record in sorted(records, key=lambda p: (p["name"], p["version"])):
        filename = safe_filename(record["artifact_filename"])
        size = regular(directory / filename).stat().st_size
        binary_total += size
        published = datetime.datetime.fromisoformat(record["publication_time"])
        if published.tzinfo is None:
            fail("package publication time must include a timezone")
        exact_time = html.escape(record["publication_time"], quote=True)
        friendly_time = html.escape(published.astimezone(datetime.timezone.utc).strftime("%d %b %Y"))
        escaped_filename = html.escape(filename, quote=True)
        binary_rows.append(
            f'<tr><th scope="row"><a href="{escaped_filename}">{escaped_filename}</a></th>'
            f'<td><time datetime="{exact_time}" title="{exact_time}">{friendly_time}</time></td>'
            f'<td data-bytes="{size}">{human_size(size)} <span class="exact-bytes">({size:,} bytes)</span></td></tr>')
    binary_count = len(binary_rows)
    noun = "binary" if binary_count == 1 else "binaries"
    if binary_rows:
        binary_inventory = (
            '<details class="binary-inventory"><summary>Browse published binaries — '
            f'{binary_count} {noun}, {human_size(binary_total)} ({binary_total:,} bytes)</summary>'
            '<div class="table"><table><caption>Package binaries currently stored and distributed by this repository</caption>'
            '<thead><tr><th scope="col">File</th><th scope="col">Published</th><th scope="col">Size</th></tr></thead>'
            f'<tbody>{"".join(binary_rows)}</tbody>'
            f'<tfoot><tr><th scope="row" colspan="2">Total package storage</th><td>{human_size(binary_total)} '
            f'<span class="exact-bytes">({binary_total:,} bytes)</span></td></tr></tfoot></table></div></details>')
    else:
        binary_inventory = ('<details class="binary-inventory"><summary>Browse published binaries — 0 binaries, 0 B</summary>'
                            '<p>No package binaries are currently stored.</p></details>')
    template = regular("templates/index.html.tmpl").read_text()
    substitutions = {"database": html.escape(config["repository"]["database_name"]),
                     "owner": html.escape(config["github"]["owner"], quote=True),
                     "pages_url": html.escape(config["github"]["pages_url"], quote=True),
                     "fingerprint": config["signing"]["fingerprint"],
                     "caur_version": html.escape(metadata["last_upgraded_by"]),
                     "template_version": html.escape(metadata["template_version"]),
                     "setup": markdown_html(installation(config)), "catalog": catalog,
                     "binary_inventory": binary_inventory}
    for key, value in substitutions.items():
        template = template.replace("{{" + key + "}}", value)
    (directory / "index.html").write_text(template)
    write_json(directory / "packages.json", active)
    (directory / "setup.sh").write_text(setup_script(config))
    (directory / "setup.sh").chmod(0o755)
    (directory / "style.css").write_text(selected_style(config))


def verify_directory(config, directory):
    progress(f"Verifying publication artifact structure and checksums in {Path(directory).name}...")
    directory = Path(directory)
    value = read_json(directory / "manifest.json")
    validate_manifest(config, value)
    targets = manifest_architectures(value)
    if value.get("fingerprint") != config["signing"]["fingerprint"] or value.get("database_name") != config["repository"]["database_name"]:
        fail("artifact identity mismatch")
    expected_files = set(value["files"]) | {"manifest.json"}
    if {path.name for path in directory.iterdir()} != expected_files:
        fail("publication artifact contains missing or unrelated files")
    for filename, expected in value["files"].items():
        safe_filename(filename)
        if checksum(directory / filename) != expected:
            fail(f"artifact checksum mismatch: {filename}")
    with keyring(config) as env:
        progress("Verifying package metadata and detached signatures...")
        seen = set()
        for record in value["packages"]:
            filename = safe_filename(record["artifact_filename"])
            info = archive_info(directory / filename)
            identity = (info["name"], info["version"], info["architecture"])
            if identity in seen or info["architecture"] not in targets + ["any"]:
                fail("duplicate or unsupported manifest package architecture")
            seen.add(identity)
            if info["name"] != record["name"] or info["version"] != record["version"] or info["architecture"] != record["architecture"]:
                fail("manifest package differs from archive metadata")
            if record["checksum"] != checksum(directory / filename) or record["signature_filename"] != filename + ".sig":
                fail("manifest package checksum/signature mismatch")
            slug(record["source_repository"])
            verify_signature(directory / filename, env)
        for target in targets:
            db = database_name(config, target)
            for kind in ("db", "files"):
                canonical, alias = directory / f"{db}.{kind}.tar.gz", directory / f"{db}.{kind}"
                if checksum(canonical) != checksum(alias):
                    fail("canonical database and pacman alias differ")
                verify_signature(canonical, env)
                verify_signature(alias, env)
    if (directory / "repository-signing-key.asc").read_bytes() != regular(config["signing"]["public_key_file"]).read_bytes():
        fail("artifact public key differs from committed public key")


def publish():
    progress("Loading publication configuration and validating generated documentation...")
    config, packages = load()
    check_docs(config, packages)
    public, previous = WORK / "public", WORK / "previous"
    if public.exists() or previous.exists():
        fail("publication staging already exists; use a fresh runner to avoid unrelated-file overwrite")
    progress("Fetching and verifying the previous publication for retention and rollback...")
    previous_manifest = fetch_previous(config, previous)
    public.mkdir(parents=True)
    package_map = {entry["name"]: entry for entry in packages}
    records = []
    if previous_manifest:
        for record in previous_manifest["packages"]:
            if record["name"] not in package_map:
                fail(f'published package {record["name"]} has no managed definition; disable or purge explicitly')
            if record["source_repository"] != package_map[record["name"]]["source"]["repository"]:
                fail("previous package source differs from authoritative managed provenance")
            records.append(record)
    publication_time = datetime.datetime.now(datetime.timezone.utc).isoformat()
    # Inspect untrusted returned artifacts as regular files without sourcing package code.
    build_files = sorted((WORK / "build").glob("*.pkg.tar.zst"))
    for artifact in build_files:
        progress(f"Inspecting unsigned build artifact {artifact.name}...")
        metadata = archive_info(artifact)
        entry = package_map.get(metadata["name"])
        if not entry or not entry["enabled"]:
            fail("build returned an unknown/disabled package")
        info = entry["_info"]
        if (metadata["version"] != info["full_version"] or metadata["architecture"] not in info["architectures"] or
                metadata["architecture"] not in architectures(config) + ["any"] or
                metadata["architecture"] != artifact_architecture(info, metadata["architecture"])):
            fail("build artifact differs from authoritative package version/architecture")
        existing = next((r for r in records if r["name"] == metadata["name"] and r["version"] == metadata["version"]
                         and r["architecture"] == metadata["architecture"]), None)
        if existing:
            # Rebuilding the same revision can differ in timestamps; preserve the verified published binary.
            print(f'Retained existing {metadata["name"]} {metadata["version"]}; idempotent publication')
            continue
        record = dict(metadata, source_repository=entry["source"]["repository"],
                      artifact_filename=artifact.name, signature_filename=artifact.name + ".sig",
                      checksum=checksum(artifact), publication_time=publication_time)
        records.append(record)
    for entry in packages:
        if entry["enabled"]:
            for target in package_targets(config, entry["_info"]):
                if not any(r["name"] == entry["name"] and r["version"] == entry["_info"]["full_version"]
                           and r["architecture"] == artifact_architecture(entry["_info"], target) for r in records):
                    fail(f'missing {target} build artifact for enabled package {entry["name"]}')
    progress("Applying retention and package disable/purge policy...")
    kept = retain(config, packages, records)
    progress("Importing protected signing material and signing new publication files...")
    with keyring(config, private=True) as env:
        for record in kept:
            filename = safe_filename(record["artifact_filename"])
            old = previous / filename
            source = old if old.exists() else WORK / "build" / filename
            shutil.copyfile(regular(source), public / filename)
            if old.exists():
                shutil.copyfile(regular(str(old) + ".sig"), public / (filename + ".sig"))
                verify_signature(public / filename, env)
            else:
                sign(public / filename, config, env)
        progress("Generating and signing the pacman repository databases...")
        database(config, public)
        for target in architectures(config):
            for kind in ("db", "files"):
                for suffix in (kind, kind + ".tar.gz"):
                    sign(public / f'{database_name(config, target)}.{suffix}', config, env)
    shutil.copyfile(regular(config["signing"]["public_key_file"]), public / "repository-signing-key.asc")
    progress("Rendering the consumer catalog and setup files...")
    render_site(config, packages, public, kept)
    files = {regular(path).name: checksum(path) for path in sorted(public.iterdir())}
    write_json(public / "manifest.json", {
        "schema_version": 2, "architectures": architectures(config),
        "commit": os.environ.get("GITHUB_SHA", run(["git", "rev-parse", "HEAD"]).strip()),
        "fingerprint": config["signing"]["fingerprint"], "database_name": config["repository"]["database_name"],
        "publication_time": publication_time, "packages": kept, "files": files,
    })
    progress("Performing final byte, metadata, and signature verification...")
    verify_directory(config, public)
    total = sum(regular(path).stat().st_size for path in public.iterdir())
    if total > config["retention"]["warning_budget_bytes"]:
        print(f"::warning::Complete Pages artifact is {total} bytes, above warning budget; retaining current and previous versions.")
    old_names = {r["artifact_filename"] for r in (previous_manifest or {}).get("packages", [])}
    kept_names = {r["artifact_filename"] for r in kept}
    summary = {"added": sorted(kept_names - old_names), "retained": sorted(kept_names & old_names),
               "removed": sorted(old_names - kept_names),
               "disabled": [p["name"] for p in packages if not p["enabled"] and not p.get("purge")],
               "purged": [p["name"] for p in packages if p.get("purge")], "artifact_bytes": total}
    print(json.dumps(summary, indent=2))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
            stream.write("## Publication\n```json\n" + json.dumps(summary, indent=2) + "\n```\n")


def consumer(config, directory):
    """Test the documented trust model in a fresh Arch container, not the host keyring."""
    progress("Verifying the assembled publication before consumer testing...")
    directory = Path(directory).resolve()
    verify_directory(config, directory)
    if TARGET not in architectures(config):
        print(f"Skipped consumer verification: {TARGET} is not configured.")
        return
    with tempfile.TemporaryDirectory(prefix="caur-consumer-") as temp:
        scratch = Path(temp) / "repo"
        copy_regular_tree(directory, scratch)
        progress("Starting a fresh Arch consumer container...")
        with arch(scratch) as container:
            fingerprint = config["signing"]["fingerprint"]
            db = database_name(config, TARGET)
            # Serving over loopback tests pacman's HTTP transport; deployed HTTPS is byte-verified separately.
            exec_arch(container, "python -m http.server 8765 --bind 127.0.0.1 >/tmp/caur-http.log 2>&1 &", user="root")
            script = f"""pacman-key --init
pacman-key --populate {'archlinuxarm' if TARGET == 'aarch64' else 'archlinux'}
cp /work/repository-signing-key.asc /tmp/repository-signing-key.asc
gpg --show-keys --with-colons /tmp/repository-signing-key.asc | grep -F {shlex.quote(fingerprint)}
pacman-key --add /tmp/repository-signing-key.asc
pacman-key --finger {shlex.quote(fingerprint)}
pacman-key --lsign-key {shlex.quote(fingerprint)}
rm /tmp/repository-signing-key.asc
printf '\\n[{db}]\\nSigLevel = Required DatabaseRequired\\nServer = http://127.0.0.1:8765\\n' >> /etc/pacman.conf
pacman -Syy --noconfirm
"""
            progress("Initializing consumer trust and synchronizing the signed database...")
            exec_arch(container, script, user="root")
            # Query and install each currently enabled package, including archive signature enforcement.
            catalog = read_json(directory / "packages.json")
            names = sorted({p["name"] for p in catalog if p["architecture"] in (TARGET, "any")})
            if names:
                progress(f"Installing {len(names)} enabled package(s) with required signatures...")
                exec_arch(container, "pacman -S --noconfirm -- " + " ".join(shlex.quote(db + "/" + name) for name in names), user="root")
            # Negative check: removing the required database signature must fail a fresh sync.
            progress("Confirming an unsigned repository database is rejected...")
            exec_arch(container, f"rm /work/{shlex.quote(db + '.db.sig')}", user="root")
            exec_arch(container, f"rm -f /var/lib/pacman/sync/{shlex.quote(db)}*; "
                      "if pacman -Syy --noconfirm; then echo 'unsigned database accepted' >&2; exit 1; fi", user="root")
    print("Fresh Arch consumer key trust, package installation, and required database signatures verified.")


def current(config, required=False):
    progress("Verifying this workflow commit is still the default-branch head...")
    target = github_identity(config)
    head = gh_api(f'repos/{target}/commits/{urllib.parse.quote(config["github"]["default_branch"], safe="")}')["sha"]
    sha = os.environ.get("GITHUB_SHA", run(["git", "rev-parse", "HEAD"]).strip())
    value = head == sha
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write(f"current={'true' if value else 'false'}\n")
    if not value and required:
        fail("stale publication: default branch has advanced; refuse to replace a newer deployment")
    print("Current default-branch commit." if value else "Stale commit; publication skipped.")


def verify_https(config):
    progress("Fetching deployed HTTPS bytes with cache revalidation...")
    with tempfile.TemporaryDirectory(prefix="caur-https-") as temp:
        directory = Path(temp) / "published"
        value = fetch_previous(config, directory)
        if value is None:
            fail("deployed repository is missing")
        expected = os.environ.get("GITHUB_SHA")
        progress("Comparing the deployed manifest with the expected workflow commit...")
        if expected and value.get("commit") != expected:
            fail("HTTPS repository does not correspond to the deployed commit; rollback required")
        if manifest_architectures(value) != architectures(config):
            fail("deployed repository architectures differ from the reviewed configuration")
        print("Deployed HTTPS repository checksums and signatures verified.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("inspect", "archive-discover", "validate", "pr-validate", "updates", "collect-updates", "open-prs", "update-status", "publish",
                                            "consumer", "current", "verify-https", "verify-directory", "published-versions"))
    parser.add_argument("path", nargs="?")
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--base", help="Immutable base commit for operation-specific PR validation")
    parser.add_argument("--destination")
    parser.add_argument("--asset-patterns", default="[]")
    parser.add_argument("--asset")
    parser.add_argument("--require", action="store_true")
    parser.add_argument("--missing-published", action="store_true", help="Build only versions absent from a verified HTTPS predecessor")
    args = parser.parse_args()
    if args.operation == "archive-discover":
        if not args.path or not args.destination:
            fail("archive-discover requires source repository and --destination")
        print(json.dumps(discover_archives(args.path, args.destination,
                                          json.loads(args.asset_patterns), args.asset)))
    elif args.operation == "inspect":
        if not args.path:
            fail("inspect requires a package definition directory")
        print(json.dumps({"srcinfo": inspect(Path(args.path))}))
    elif args.operation == "validate":
        validate(args.build, args.missing_published)
    elif args.operation == "pr-validate":
        pr_validate(args.base)
    elif args.operation == "updates":
        updates()
    elif args.operation == "collect-updates":
        collect_updates()
    elif args.operation == "open-prs":
        open_prs()
    elif args.operation == "update-status":
        update_status()
    elif args.operation == "publish":
        publish()
    else:
        config, _ = load()
        if args.operation == "consumer":
            consumer(config, args.path)
        elif args.operation == "current":
            current(config, args.require)
        elif args.operation == "verify-https":
            verify_https(config)
        elif args.operation == "verify-directory":
            verify_directory(config, Path(args.path))
        elif args.operation == "published-versions":
            value = manifest(config, optional=True)
            print(json.dumps([p["version"] for p in (value or {}).get("packages", []) if p["name"] == args.path]))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"caur automation: {safe_diagnostic(str(error))}", file=sys.stderr)
        sys.exit(1)

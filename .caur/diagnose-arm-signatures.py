#!/usr/bin/env python3
"""Temporary PR #22 probe: public package bytes only; remove after diagnosis."""
import importlib.util
import inspect
from pathlib import Path
import sys
import tempfile


def probe():
    import base64
    import ctypes
    import ctypes.util
    import hashlib
    import os
    from pathlib import Path
    import re
    import subprocess
    import tarfile
    import tempfile
    import urllib.parse
    import urllib.request

    fingerprint = "68B3537F39A313B3E574D06777193F152BDBE6A6"
    home = "/etc/pacman.d/gnupg"

    def report(label, value):
        print(f"ARM signature probe: {label}: {value}", flush=True)

    def command(args, cwd="/"):
        return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=60)

    class MirrorRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, response, code, message, headers, url):
            parsed = urllib.parse.urlsplit(url)
            if (parsed.scheme != "https" or parsed.netloc != "ca.us.mirror.archlinuxarm.org"):
                raise RuntimeError("unexpected package redirect")
            return super().redirect_request(request, response, code, message, headers, url)

    report("architecture", os.uname().machine)
    report("uid", os.getuid())
    for tool in ("gpg", "pacman"):
        result = command([tool, "--version"])
        line = next((line for line in result.stdout.splitlines() if line.strip()), "")
        report(f"{tool} version", re.sub(r"[^A-Za-z0-9 .()_-]", "?", line)[:120])

    # Read the synchronized package record, without expanding any application.
    fields = None
    with tarfile.open("/var/lib/pacman/sync/extra.db") as database:
        for member in database:
            if not member.isfile() or not member.name.endswith("/desc"):
                continue
            if member.size > 1024 * 1024:
                raise RuntimeError("oversized package record")
            text = database.extractfile(member).read().decode()
            record = {}
            for block in text.strip().split("\n\n"):
                key, _, value = block.partition("\n")
                record[key] = value.strip()
            if record.get("%NAME%") == "glib-networking":
                if fields is not None:
                    raise RuntimeError("ambiguous glib-networking record")
                fields = record
    if fields is None:
        raise RuntimeError("glib-networking not found in extra database")
    filename = fields["%FILENAME%"]
    if not re.fullmatch(r"glib-networking-[A-Za-z0-9:._+~-]+-aarch64\.pkg\.tar\.(?:xz|zst)", filename):
        raise RuntimeError("unsafe package filename")
    digest = fields["%SHA256SUM%"]
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise RuntimeError("invalid package digest")
    signature = base64.b64decode(fields.get("%PGPSIG%", ""), validate=True)
    report("database signature bytes", len(signature))
    if not 0 < len(signature) <= 65536:
        raise RuntimeError("missing or oversized database signature")

    with tempfile.TemporaryDirectory(prefix="caur-arm-signature-") as temp:
        directory = Path(temp)
        package = directory / filename
        sigfile = Path(str(package) + ".sig")
        sigfile.write_bytes(signature)
        # HTTPS only, fixed official mirror, bounded bytes. No URL from a recipe.
        url = "https://ca.us.mirror.archlinuxarm.org/aarch64/extra/" + filename
        with urllib.request.build_opener(MirrorRedirect()).open(url, timeout=60) as response:
            if not response.url.startswith("https://ca.us.mirror.archlinuxarm.org/"):
                raise RuntimeError("unexpected package redirect")
            data = response.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise RuntimeError("oversized probe package")
        report("package SHA256 matches database", hashlib.sha256(data).hexdigest() == digest)
        if hashlib.sha256(data).hexdigest() != digest:
            raise RuntimeError("package digest mismatch")
        package.write_bytes(data)

        keys = command(["gpg", "--homedir", home, "--batch", "--no-tty",
                        "--with-colons", "--list-keys", fingerprint])
        report("public key lookup exit", keys.returncode)
        records = [line.split(":") for line in keys.stdout.splitlines()]
        report("expected public key present",
               any(row[0] == "fpr" and len(row) > 9 and row[9] == fingerprint for row in records))
        report("public key validity", ",".join(row[1] for row in records if row[0] == "pub"))

        # Never print GPG stderr or user IDs: report only controlled public status tags.
        for cwd in ("/", "/work"):
            result = command(["gpg", "--homedir", home, "--batch", "--no-tty",
                              "--status-fd", "1", "--verify", str(sigfile), str(package)], cwd)
            tags = [line.split()[1] for line in result.stdout.splitlines()
                    if line.startswith("[GNUPG:] ") and len(line.split()) > 1]
            report(f"direct GPG cwd={cwd} exit", result.returncode)
            report(f"direct GPG cwd={cwd} statuses",
                   ",".join(tag for tag in tags if re.fullmatch(r"[A-Z_]+", tag)))
            report(f"direct GPG cwd={cwd} expected signer",
                   any(line.startswith("[GNUPG:] VALIDSIG " + fingerprint + " ")
                       for line in result.stdout.splitlines()))

        # Exercise GPGME directly with the same engine homedir as libalpm.
        library = ctypes.util.find_library("gpgme")
        if library is None:
            raise RuntimeError("GPGME library not found")
        gpgme = ctypes.CDLL(library)
        pointer = ctypes.c_void_p
        signatures = {
            "gpgme_check_version": (ctypes.c_char_p, [ctypes.c_char_p]),
            "gpgme_set_engine_info": (ctypes.c_uint, [ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p]),
            "gpgme_new": (ctypes.c_uint, [ctypes.POINTER(pointer)]),
            "gpgme_data_new_from_file": (ctypes.c_uint, [ctypes.POINTER(pointer), ctypes.c_char_p, ctypes.c_int]),
            "gpgme_op_verify": (ctypes.c_uint, [pointer, pointer, pointer, pointer]),
            "gpgme_strerror": (ctypes.c_char_p, [ctypes.c_uint]),
            "gpgme_release": (None, [pointer]),
            "gpgme_data_release": (None, [pointer]),
        }
        for name, (restype, argtypes) in signatures.items():
            function = getattr(gpgme, name)
            function.restype, function.argtypes = restype, argtypes
        report("GPGME version", gpgme.gpgme_check_version(None).decode("ascii"))
        error = gpgme.gpgme_set_engine_info(0, None, home.encode())
        report("GPGME engine setup error code", error)
        if error:
            raise RuntimeError("GPGME engine setup failed")
        for cwd in ("/", "/work"):
            context, signature_data, package_data = pointer(), pointer(), pointer()
            previous = os.getcwd()
            try:
                os.chdir(cwd)
                error = gpgme.gpgme_new(ctypes.byref(context))
                if not error:
                    error = gpgme.gpgme_data_new_from_file(
                        ctypes.byref(signature_data), os.fsencode(sigfile), 1)
                if not error:
                    error = gpgme.gpgme_data_new_from_file(
                        ctypes.byref(package_data), os.fsencode(package), 1)
                if not error:
                    error = gpgme.gpgme_op_verify(context, signature_data, package_data, None)
                # Operation success alone does not assert a valid/trusted signature.
                report(f"GPGME cwd={cwd} operation error code", error)
                message = gpgme.gpgme_strerror(error).decode("utf-8", errors="replace")
                report(f"GPGME cwd={cwd} operation status",
                       re.sub(r"[^A-Za-z0-9 .()_-]", "?", message)[:160])
            finally:
                if package_data:
                    gpgme.gpgme_data_release(package_data)
                if signature_data:
                    gpgme.gpgme_data_release(signature_data)
                if context:
                    gpgme.gpgme_release(context)
                os.chdir(previous)

        # Tighten local-file checking in this disposable probe only. Download-only
        # and --nodeps ensure no ARM package or install script is executed.
        config = directory / "pacman.conf"
        text = Path("/etc/pacman.conf").read_text()
        text, count = re.subn(r"(?m)^\s*LocalFileSigLevel\s*=.*$",
                             "LocalFileSigLevel = Required TrustedOnly", text)
        if count != 1:
            raise RuntimeError("unexpected local-file signature configuration")
        config.write_text(text)
        for cwd in ("/", "/work"):
            # A failed pacman verification may delete its input after confirmation.
            package.write_bytes(data)
            sigfile.write_bytes(signature)
            result = command(["pacman", "--config", str(config), "--arch", "aarch64",
                              "-Uddw", "--noconfirm", str(package)], cwd)
            report(f"pacman cwd={cwd} exit", result.returncode)
            diagnostics = result.stdout + result.stderr
            for marker in ("GPGME error", "Inappropriate ioctl for device",
                           "missing required signature", "unknown trust", "marginal trust",
                           "invalid or corrupted package", "Permission denied"):
                report(f"pacman cwd={cwd} {marker}", marker in diagnostics)


def main():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("caur_automation", Path(__file__).with_name("automation.py"))
    automation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(automation)
    with tempfile.TemporaryDirectory(prefix="caur-arm-probe-") as temp:
        with automation.arch(Path(temp)) as container:
            automation.exec_arch(container, "python3 - <<'CAUR_PROBE'\n" +
                                 inspect.getsource(probe) + "\nprobe()\nCAUR_PROBE", user="root")


if __name__ == "__main__":
    main()

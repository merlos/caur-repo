# caur-repo

<!-- caur:generated:start -->
<!-- Authoritative inputs: repository.yaml, packages/*/package.yaml, .SRCINFO.
Edit this template, not the generated README section. -->
## Consumer setup

Supported Linux architectures: x86_64, aarch64. ARM64 requires Arch Linux ARM; macOS is not supported. Choose only the section matching `uname -m`. Obtain the expected full fingerprint through a separate maintainer-controlled channel. The download URL alone does not prove authenticity.

Expected fingerprint: `7B3B5A9276002717DCCD9FE4C49B656B59821BCF`

```bash
curl --fail --silent --show-error --location \
  --output /tmp/repository-signing-key.asc \
  https://caur-repo.merlos.org/repository-signing-key.asc
gpg --show-keys --with-fingerprint /tmp/repository-signing-key.asc
```

**STOP: manually compare the entire fingerprint with the independently obtained fingerprint. Do not continue if it differs.**

```bash
sudo pacman-key --add /tmp/repository-signing-key.asc
sudo pacman-key --finger '7B3B5A9276002717DCCD9FE4C49B656B59821BCF'
```

**Manually compare the full fingerprint again before locally trusting it.**

```bash
sudo pacman-key --lsign-key '7B3B5A9276002717DCCD9FE4C49B656B59821BCF'
rm /tmp/repository-signing-key.asc
```

Add to `/etc/pacman.conf`:

x86_64:

```ini
[caur-repo]
SigLevel = Required DatabaseRequired
Server = https://caur-repo.merlos.org
```

aarch64:

```ini
[caur-repo-aarch64]
SigLevel = Required DatabaseRequired
Server = https://caur-repo.merlos.org
```

```bash
sudo pacman -Syy
sudo pacman -S <package-name>
```

After this setup, `yay` and `paru` use the same binary repository through pacman. Never disable signature verification.


## Maintained package definitions

- `agenthub` — [source](https://github.com/merlos/agenthub) (reviewed definition; publication pending until a successful build)
- `caur` — [source](https://github.com/merlos/caur) (reviewed definition; publication pending until a successful build)
- `qued` — [source](https://github.com/merlos/qued) (reviewed definition; publication pending until a successful build)


The [published catalog](site/index.html) is generated from verified publication artifacts, not unbuilt definitions. Visit the configured Pages URL for current binaries.

<!-- caur:generated:end -->

## Maintainer notes

See [maintainer documentation](docs/maintainers.md).

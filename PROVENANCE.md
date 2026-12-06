# Source provenance and licensing

The generator, HMI controller, rollback helper, final installer, systemd units and original tests come from the QIDI Q2 Optimization project. The standalone CLI and release tests were written for this package. The release copy of the helper queries Moonraker via `localhost` with proxies disabled. The scripts that verify the helper and each other carry the corresponding release hashes.

The packaging review found no imported or vendored third-party source in the selected files. Execution uses the Python standard library and Linux utilities already present on the printer, including systemd. Those dependencies are outside the archive. The generator checks and edits three instructions in a local copy of a factory executable. The factory executable and generated ELF are outside the release.

The original project source and documentation in this repository are released under the [MIT License](LICENSE), copyright (c) 2026 Killjaen. The license does not cover QIDI firmware, the generated executable, or third-party dependencies, and does not grant rights to redistribute those materials.

References: [Python licensing](https://docs.python.org/3/license.html) · [GitHub repository licensing](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository).


# QIDI Q2 Freedom Patch v0.1.0

**Experimental pre-release — not a fully validated production installer.**

[Українська](README.uk.md) · [Source and licensing](PROVENANCE.md) · [MIT License](LICENSE)

This release targets automatic online firmware checks and update offers on the QIDI Q2. It generates a patched copy from the printer’s own `qidiclient`. A systemd `BindReadOnlyPaths` drop-in exposes the copy to the HMI service. The factory ELF and `core.conf` stay intact. The package contains its own tooling and requires an existing Python 3.9+ installation, systemd and sudo access on the printer.

## Why this patch exists

On an otherwise stable QIDI Q2, the firmware update offer may keep returning even after dismissal. The aim is to keep the selected firmware version without changing the printer's normal print-start or print-end routines, or replacing Klipper, Moonraker or Fluidd.

## How it works

The patch generator replaces three AArch64 branch-with-link (BL) instructions with NOPs in a **separate** copy of the stock executable. The original file remains at `/home/qidi/QIDI_Client/bin/qidiclient`. The generated file is placed at `/usr/local/lib/q2-ota/qidiclient`; the systemd drop-in `90-q2-ota.conf` selects that file for the HMI service using a read-only bind mount. Removing the project's drop-in restores the factory executable on the next HMI start.

> **Important:** This is an unofficial, firmware-specific experimental modification. Disabling OTA checks can cause you to miss security or safety fixes. Keep a recovery plan and a way to access the printer independently of its touchscreen. Never install while printing. The standalone installation wrapper has only been tested offline; the underlying patch and rollback were tested on one printer.

## Compatibility

Tested on QIDI Q2 firmware **01.01.03.02** with systemd 247. The firmware label alone is insufficient. The checks require the exact factory ELF SHA-256 `c222bb9c77df6fe714e974f915834841be96c291bb75d44cd6f4d371e174f423` and the matching factory `core.conf`. The generator also verifies the ELF layout, the three original instructions and the resulting candidate SHA-256 `61e1b11f5906256256ac563d423b1086b23e90be76e021f906011872599401ff`.

## Install and verify

Download the repository as a ZIP (GitHub → Code → Download ZIP), extract it, and transfer the entire extracted folder to the printer over SSH/SFTP. Open the printer's Linux shell. Use an idle maintenance window with no print, heating, filament operation or firmware update. Verify the screen shows no firmware installation in progress. Keep access to SSH or the Linux console for recovery. Run these commands from the extracted directory.

```sh
sudo python3 -I -B freedom.py check
sudo python3 -I -B freedom.py install
sudo python3 -I -B freedom.py status
```

Installation generates the copy locally, tests the rollback service on the factory HMI, and starts a **30-minute guarded trial**. Check the touchscreen and the update offer in Settings → Firmware. Keep the printer idle for the trial. You can check the deadline with `systemctl list-timers --all q2-freedom-return.timer`. The timer returns the factory HMI after the trial. If the printer reboots during the trial, the timer starts a new interval. After the rollback, `status` shows the factory SHA and an empty `BindReadOnlyPaths`.

After you have confirmed the automatic return and verified the screen under the candidate, finalize the installation.

```sh
sudo python3 -I -B freedom.py finalize
sudo python3 -I -B freedom.py status
```

The final installer disables and stops the timer before activating the persistent bind. Verify the candidate SHA, `NRestarts=0` and timer `UnitFileState=disabled`. The manual systemd rollback service remains installed.

## Remove or recover

With the printer idle, run `sudo python3 -I -B freedom.py remove` to return to the factory HMI and disable the trial timer. The command retains the candidate and recovery tools on disk. If the normal workflow fails, invoke the independent service from the printer’s Linux console or SSH.

```sh
sudo systemctl start --no-block q2-freedom-return.service
sudo journalctl -b -u q2-freedom-return.service --no-pager
sudo /usr/bin/python3 -I -B /usr/local/lib/q2-freedom/q2_freedom.py status
```

The service removes the verified project drop-in and switches the running HMI when it can confirm idle conditions. If Moonraker is unavailable or the printer is busy, the next HMI start uses the factory ELF and the service retries the live switch. Recovery requires a working Linux and systemd and an intact factory ELF.

## Results and limits

The original 3 h 37 min trial recorded 137 samples. The HMI journal recorded zero successful OTA responses during the candidate window and nine after rollback. The owner observed that the update offer disappeared. The project separately verified a controlled reboot, automatic rollback, and the final persistent install. Journal observations cover the tested OTA path. Network traffic, other firmware builds, manual update paths and a production print cycle have not been validated for this release. The public command wrapper was tested offline with mocks. The on-printer observations apply to the underlying stage 2.7 components.

Run the offline tests with `python3 -B -m unittest discover -s tests`. No printer connection is required.


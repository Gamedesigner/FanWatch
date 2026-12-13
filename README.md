# FanWatch

**Which app made your PC fans spin up?** FanWatch ranks running programs by CPU and GPU use. Open History to see the last hour of activity and which program was busiest when the load spiked.

**[Download FanWatch for Windows x64](https://github.com/Gamedesigner/FanWatch/releases/latest/download/FanWatch-win-x64.zip)** · [Release notes and SHA-256](https://github.com/Gamedesigner/FanWatch/releases/latest)

![FanWatch showing sample CPU and GPU workloads, fan history and example alerts](preview.png)

*Example data. The animated fan represents combined load. FanWatch does not adjust fan speeds.*

## Get started

1. Extract the ZIP into a writable folder, such as Documents\FanWatch.
2. Run **FanWatch.exe**. No installer or administrator privileges are required. Check the release notes for signing status. To inspect a signed download, right-click the extracted executable and open **Properties → Digital Signatures → Details**. Look for **Ronald Millar** and a valid signature.
3. Check the **Blame Board** for the busiest programs. CPU is a percentage of all logical processors. GPU shows the busiest engine for each program, so the numbers can overlap.
4. Click **History** on the left to investigate a spike. Minimize to keep sampling in the system tray. Double-click the tray icon to restore the window or right-click it to exit.

Designed for 64-bit Windows 10 and 11 with .NET Framework 4.8. GPU usage by process depends on Windows performance counters. GPU temperature, power and fan percentage depend on NVIDIA drivers and nvidia-smi. Unsupported readings may be blank or show n/a. FanWatch does not measure CPU temperature or case fan RPM.

## Investigating a flag

Click a highlighted row or log entry to inspect the program, its location and why it was flagged. A flag is a clue. Legitimate programs can trigger alerts. Ending a process can lose unsaved work. FanWatch blocks the whole selection if any instance is critical, in the Windows folder, outside your interactive session, or cannot be verified. Check the path and process IDs before confirming. **Mute this path** suppresses future alerts for that path, including replacement files. It does not certify the file or its publisher. Remove the entry from whitelist.txt and restart FanWatch to undo.

FanWatch uses Windows Authenticode policy to check the file on disk. It checks embedded signatures and searches installed Windows catalogs when an embedded signature is absent. Verification uses cached Windows trust and revocation data. Missing information can leave the result unknown. A valid signature identifies a publisher and checks integrity. It cannot prove the program is safe.

FanWatch keeps history.csv, flags.log and whitelist.txt beside the executable. They can contain program names and personal paths. Keep them private. The details window may show sensitive command-line arguments. **Copy details** omits the command line. Review paths and program names before sharing a report. Close FanWatch and delete its folder to uninstall it and remove the local data.

**Search the web** sends the file name to Google. **Check on VirusTotal** opens a search for the file's SHA-256 hash. These actions and the optional Stripe links open in your browser when selected.

## Build from source

Run `build.cmd` in the source folder on 64-bit Windows with the .NET Framework compiler installed. It creates `FanWatch.exe` using Windows Forms and built-in framework libraries.

Run `test.cmd` to check signatures, report privacy and process safeguards. The test creates and ends its own temporary child process.

## Credits and license

Created by [Ron Millar](https://ronmillar.com/). You can use, modify, share or sell FanWatch under the [MIT License](LICENSE). Keep the copyright credit and permission notice with copies or substantial portions of the software.

If FanWatch helped you track down a noisy app, you can buy me [one coffee ($4.99)](https://buy.stripe.com/bJe28t0JR1aSd0k3xrgYU0d) or [a bunch of coffees ($14.99)](https://buy.stripe.com/cNi3cx64b9Hod0k4BvgYU0e). Both are optional one-time tips in USD through Stripe.

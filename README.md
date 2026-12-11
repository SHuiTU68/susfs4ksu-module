<img src="https://raw.githubusercontent.com/sidex15/susfs4ksu-binaries/refs/heads/new/susfsbanner.png" width=400px height=225px>
<a href="https://nightly.link/sidex15/susfs4ksu-module/workflows/build/v1.5.2%2B?preview">
  <img alt="Static Badge" src="https://img.shields.io/badge/Module%20CI%20Version-8A2BE2?style=for-the-badge&logo=github">
</a>

# A KernelSU module for SUSFS patched kernel #

This module installs a userspace helper tool called **ksu_susfs** and **sus_su** into /data/adb/ksu and provides a script to communicate with SUSFS kernel.
This module provides root hiding for KernelSU on the kernel level.

## Universal manager support

The module now targets the standalone APsusfs kernel patch
(`standalone/susfs_standalone_gki-6.6.patch`, GKI android15-6.6) and runs under
**Magisk, KernelSU, APatch or a bare root shell** ("none"). Manager detection
lives in `utils.sh`; the CLI is installed into the module's own `bin/` plus the
manager's bin dir when it has one, and all persistent state uses the neutral
`/data/adb/susfs4ksu` (the old `/data/adb/ap/susfs4ksu` is migrated on install).
Only the KPM deployment (`/data/adb/ap/kpm/susfs_kpm`) is APatch-specific;
every other manager gets the filesystem side from the kernel patch alone.

## APatch + KPM fork (this branch)

This branch retargets the module at **stock APatch** with a self-written
KernelPatch Module (KPM) that reimplements susfs, instead of KernelSU:

- The userspace tool talks to *our* KPM over a `kcmp` magic channel
  (`syscall(272, ...)`, no superkey), not to KernelSU's reboot-magic/`prctl`
  interface. The upstream "universal binary" from
  `sidex15/susfs4ksu-binaries` is **not** APatch-compatible; putting it at
  `/data/adb/ap/bin/ksu_susfs` breaks the install, and `action.sh` repairs that
  if it already happened.
- Stock APatch (from the release that dropped its mount code) mounts modules
  **only** through a *metamodule*: with none installed, the `system/` tree of
  every module simply never appears. That is why this repo ships a second,
  separate flashable package.

## Companion package: `kpmmount` (metamodule)

`metamodule/` is built into a second zip (`kpmmount-<sha>.zip`, id `kpmmount`,
`metamodule=1`). Flash it like any module; APatch points
`/data/adb/metamodule` at it and calls its `metamount.sh` at post-fs-data, where
it owns the whole mount policy:

- preferred engine: dcache injection by the KPM - nothing gets mounted, so
  there is nothing to hide (`/proc/mounts` untouched, `st_dev` stays the real
  partition's). **Not implemented yet.**
- fallback engine (what runs today): the real per-partition overlayfs mounts
  APatch used to do, in the global mount namespace;
- a bootloop guard (`/data/adb/kpmmount/disabled_boot`, re-armed from the Action
  button), a log at `/data/adb/kpmmount/mount.log`, and an **Action button in
  APatch Manager** (the play icon on the `KPM Mount` entry) for status, hot
  re-apply, re-arm, enable/disable and an E7/E4 preference switch.

Design notes, evidence and the phase plan:
[`kpm/docs/metamodule.md`](kpm/docs/metamodule.md).

## Notes
- Make sure you have a custom kernel with SUSFS patched in it. Check the custom kernel source to see if it has SUSFS.
- Make sure the kernel is using SUSFS 1.5.2 or later for effective hide.
- Shamiko v1.2.1 or later is acceptable (but it's highly optional to use it)
- HideMyApplist is acceptable
- ReVanced root module compatible
- Recommended to use [bindhosts](https://github.com/bindhosts/bindhosts) if you want to use systemless hosts

## SUSFS Custom settings documentation
https://github.com/sidex15/susfs4ksu-module/wiki

## Spoofing Kernel Uname guide on Revision 16+
In the new R16 of SUSFS includes a new parameter called "Spoof Kernel Build". this may confuse some users about what those are.

In the kernel version it affects this part:
```
6.1.75-android14-11-g16c5f6cd5e9b-ab12268515
```
While on the Kernel Build part is this:
```
#1 SMP PREEMPT Fri Aug 23 03:08:10 UTC 2024
```
You may check them by using these commands:
```
#This is for the Kernel Version
uname -r
#This is for the Kernel Build
uname -v
```

## Adding ro.boot.vbmeta.digest value (Will be deprecated in the next release and Latest CI)
This module will now have a directory called `VerifiedBootHash` in `/data/adb` containing `VerifiedBootHash.txt` for users with missing `ro.boot.vbmeta.digest` value to prevent partition modified and abnormal boot state detection. 
- Copy your VerifiedBootHash in the Key Attestation demo and paste it to `/data/adb/VerifiedBootHash/VerifiedBootHash.txt`

## Localization
### [Crowdin contribution (to update languages)](https://crowdin.com/project/susfs4ksu-module)

### New Language Pull Request
If you want to add your own language, use the `webui` branch and add your translations in the `./languages` directory. Make sure to test the implementation thoroughly before submitting a pull request.
Also, the name of the XML files should be the same as the language code, for example:
- For English, the file should be named `en.xml`
- For Spanish, the file should be named `es.xml`

Then add your language to the `./languages/languages.json` with this format:
<br>
```
"<your language code>": "<Name of the language (not English translation)>"
```
so it will be included in the language drop-down menu. <br>

#### NOTE: Only PR when you're going to add new languages. Updating existing languages should use Crowdin; language update PRs will be automatically rejected.

## Credits
susfs4ksu: https://gitlab.com/simonpunk/susfs4ksu/

[Among Us characters 1](https://www.reddit.com/r/AmongUs/comments/iut5y2/couldnt_find_many_pngs_of_the_among_us_characters/)

[Among Us characters 2](https://www.stickpng.com/img/cartoons/among-us/among-us-characters)

## Buy us some coffee ☕
### simonpunk
PayPal: `kingjeffkimo@yahoo.com.tw`
<br>BTC: `bc1qgkwvsfln02463zpjf7z6tds8xnpeykggtgk4kw`
### sidex15
PayPal: `sidex15.official@gmail.com`
<br>BTC: `1AVaRmoEivK94XRooqbbAgvzdTMA5cwGdc`
<br>ETH (ERC20): `0xa52151ebd2718a00af9e1dfcacfb30e1d3a94860`
<br>USDT (TRC20): `TAUbxzug7cygExFunhFBiG6ntmbJwz7Skn`
<br>USDT (ERC20): 
`0xa52151ebd2718a00af9e1dfcacfb30e1d3a94860`

## Stars 🌟
[![Stars 🌟](https://starchart.cc/sidex15/susfs4ksu-module.svg?variant=adaptive)](https://starchart.cc/sidex15/susfs4ksu-module)

## Legal Disclaimer
```
This project is a non-commercial, fan-made tool. It is not affiliated with, endorsed by, or associated with Innersloth LLC.

"Among Us" and all related characters and elements are trademarks and copyrights of Innersloth LLC.

This project is intended for educational and personal use only. It is not intended for any commercial purposes or distribution.
```

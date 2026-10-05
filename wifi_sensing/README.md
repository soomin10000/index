# wifi_sensing — Wi-Fi CSI sensing on the pi4

Goal: test Wi-Fi sensing (presence/motion, maybe breathing) from the video
https://www.youtube.com/watch?v=oBDX_dPvq4A (content not read — YouTube fetch returned only the footer).
Status: HARDWARE IN (4 Oct 2026). Dongles installed on pi4 and weeny; OS images chosen; nothing built yet. See 'Progress 4 Oct'.

## How it works
CSI (Channel State Information) is per-subcarrier amplitude/phase measured on every received frame.
A person moving between/near transmitter and receiver changes it. The receiver must hear a steady
stream of frames (~100 pkt/s) from a transmitter on a fixed channel.

## Kit
| Item | Role | Status |
|---|---|---|
| pi4 (192.168.1.240, BCM43455 onboard Wi-Fi) | CSI receiver (Nexmon CSI, 1x1) | owned |
| RTL8188 USB Wi-Fi dongle | SSH + data backhaul (onboard radio is busy in monitor mode; no wired Ethernet available) | ORDERED 2 Oct |
| Spare microSD 16 GB+ | old Raspberry Pi OS for Nexmon, so the pi4's current card stays untouched | TO BUY/FIND |
| Transmitter | steady frame source: **weeny (Pi Zero W) proposed** for a first smoke test on its own spare SD; else second Pi (3B+/4/Zero 2 W) or XIAO ESP32-C6; laptop ping for smoke test only | PROPOSED: weeny |
| micro-USB OTG adapter | only needed if the dongle goes on weeny (Zero W) | TO BUY (~£3) |
| Power + placement | 2-4 m apart, person near the line between them | TBD |

## Gotchas to remember
- **pi4 is wireless-only** (UniFi client reservation, MAC dc:a6:32:9c:1f:bb) and currently runs **Debian 13 trixie**,
  is on the dashboard (/pi4) and is the **honeypot attack host** for weeny. CSI work takes its onboard radio
  off the LAN, so use the separate SD card and expect /pi4 + honeypot tests to be unavailable while it is in CSI mode.
- **Nexmon CSI is version-locked**: needs BCM43455c0 firmware `7_45_189` and a matching kernel from an older
  Raspberry Pi OS. Trixie's kernel (6.12) is probably NOT supported: check `seemoo-lab/nexmon_csi` README first.
- **Dongle driver** must also exist on that older kernel: RTL8188CUS (`0bda:8176/8178`) = in-kernel `rtl8192cu`, easy.
  RTL8188EUS (`0bda:8179`) = `rtl8xxxu` or out-of-tree `rtl8188eus` DKMS, fiddlier. Check with `lsusb` on arrival.
  Use a USB 2 port (black) to avoid USB3 noise on 2.4 GHz.
- **Channel:** use 5 GHz, NOT ch 64 (the mesh uplink, see AP channel fix). Pick 36 or 149 and keep the transmitter on the same one.
  Briefly raising a competing 5 GHz signal is harmless but avoid sitting on the mesh channel.
- Pi4 has one antenna: presence/motion works, breathing/gesture is marginal, pose-estimation demos are out of reach.
- Do not use the Alfa that Kismet uses on steve.

## weeny (Pi Zero W) as transmitter or receiver
- Chip BCM43430 is supported by Nexmon CSI (from memory, verify README): **2.4 GHz only, 20 MHz, 64 subcarriers**. Noisier than the pi4 on 5 GHz; avoid the 1/6/11 split channels' neighbours as far as possible.
- Single-core armv6, ~426 MB RAM: capture/transmit only, analyse on steve.
- **weeny is the live honeypot** (wlan0 only, bait IP .5, mgmt .247 on SSH port 2222, comitup + OpenCanary). CSI/monitor mode takes its radio off the LAN, so honeypot is down during the test. Use a separate SD card.
- If weeny is the transmitter on 2.4 GHz, pi4 must capture on the same 2.4 GHz channel (its BCM43455 supports that), which replaces the 5 GHz recommendation for this smoke test.
- **Dongle on a Zero W:** two micro-USB ports. Middle one marked USB = data/OTG; corner one marked PWR = power only. Put a micro-B OTG adapter (micro-B male to USB-A female) in USB, dongle in the adapter, 5 V supply in PWR. Use a decent 2 A supply (RTL8188 draws ~100-200 mA, weak chargers brown out). Verify with `lsusb` + `dmesg | tail`; it appears as `wlan1`. Beware NetworkManager/comitup reacting to the new interface.
- Suggested sequence: pi4 = receiver, weeny = transmitter for a first smoke test; move to a dedicated board or 5 GHz if there is a usable signal.

## Plan
1. **Prep (no hardware needed)**: read `seemoo-lab/nexmon_csi` README; note the exact supported OS image + kernel for the Pi 4.
   Decide transmitter (second Pi vs C6). Source the SD card.
2. **When the dongle arrives**: `lsusb`, `dmesg | tail`; confirm chipset/driver (see gotchas).
3. **Flash the spare SD** with the Nexmon-compatible Raspberry Pi OS. Boot pi4, join Wi-Fi via the dongle (not wlan0),
   confirm SSH from steve. Pi-hole/UniFi reservation: the dongle will have a new MAC, so give it its own reservation + DNS name (e.g. `pi4-csi`).
4. **Build Nexmon + nexmon_csi** (firmware patch, `nexutil`, `makecsiparams`). Set channel/bandwidth (start 20 MHz on ch 36 = 64 subcarriers; try 80 MHz later).
5. **Transmitter**: second Pi injecting frames, or ESP32-C6 soft AP / ping at ~100 pkt/s on the same channel.
   Smoke test with a laptop ping if neither is ready.
6. **Capture**: `tcpdump -i wlan0 dst port 5500` -> pcap, confirm CSI frames arrive.
7. **Analyse on steve**: Python (`csiread` or own pcap parser), plot amplitude heatmap over time, then a variance-based
   "movement" score. Test: walk across the link, stand still, leave the room; try sitting still for breathing.
8. **Optional integration**: poller + card in home_menu (`pollers/wifisense.py`, `pages/wifisense.html`) showing presence/motion.
   Only if the test shows a usable signal.
9. **Restore**: put the original pi4 SD back; re-check /pi4 and honeypot attack console.

## Open questions
- Transmitter: weeny proposed for the smoke test; confirm.
- What did the video actually demo (presence, breathing, pose)? That sets the success criterion.
- Is a different, dedicated Pi for this better than pausing the pi4's other roles?

## Not committed
Directory is untracked in the parent index repo. Never `git add -A` there; stage explicitly only if Simon asks.

## Progress 4 Oct 2026
- **pi4 dongle**: RTL8188ETV (0bda:0179 = RTL8188EU rev D, 1T1R) seen as wlan1, in-kernel `rtl8xxxu` + firmware loaded. Not associated yet. Re-check driver on the 5.10 image.
- **weeny**: was unreachable (192.168.1.247:2222 and .5 no ping) after dongle fitted; cause unknown (power-cycle / brownout / comitup?). Dongle on weeny is probably unnecessary for a transmitter.
- **CORRECTION**: Pi Zero W (BCM43430a1) is NOT supported by nexmon_csi (only bcm43455c0 Pi 3B+/4B/5, plus Nexus 5/6P, RT-AC86U). weeny can only be a plain transmitter, never a CSI receiver.
- **OS choices**: pi4 = Raspberry Pi OS Lite 32-bit **Bullseye 2022-01-28 (kernel 5.10.92)**, on spare SD, then `apt-mark hold raspberrypi-kernel raspberrypi-kernel-headers` before any upgrade. Anything from Feb 2023 on is 5.15/6.1. weeny = Bookworm Lite 32-bit 2026-09-15 on its own spare SD.
- Pi4 image URL: https://downloads.raspberrypi.com/raspios_lite_armhf/images/raspios_lite_armhf-2022-01-28/2022-01-28-raspios-bullseye-armhf-lite.zip (existence not verified; check `.zip.sha256` alongside).
- weeny image downloaded + sha256 verified on steve: ~/Downloads/2026-09-15-raspios-bookworm-armhf-lite.img.xz
- Headless setup for the Jan 2022 image (predates userconf.txt): empty `ssh` file + `wpa_supplicant.conf` (country=GB) in boot partition; default pi/raspberry, run `passwd` at once; keep user `pi`. Simon is flashing the pi4 card (4 Oct).
- Next: boot pi4, ssh, reserve its IP in UniFi, hold kernel, build nexmon + nexmon_csi, pick a 2.4 GHz channel (1/6/11) matching weeny's AP for the smoke test.

## Progress 4 Oct (later)
- pi4 now on Pi OS Lite Bullseye 2022-01-28 (5.10.92-v7l+), kernel/headers/bootloader held. Headers installed BEFORE `apt update` (hold blocks uninstalled pkgs). Never `apt upgrade`.
- Dongle = `r8188eu` staging driver on 5.10 (NOT rtl8xxxu), wlan1 MAC 04:ba:36:3b:b6:28, `192.168.1.83` reserved (name pi4-csi). Needs `wpa_supplicant -D wext`; persisted via /etc/systemd/system/wlan1-up.service (untested across reboot). wlan0 = .240.
- Nexmon base built in /home/pi/nexmon (libisl.so.10 + libmpfr.so.4 built from buildtools). nexmon_csi cloned into patches/bcm43455c0/7_45_189/. Stock fw backup: /home/pi/brcmfmac43455-sdio.bin.orig-7.45.241 (verify exists). Running fw was 7.45.241.
- `couldbe` is on 2.4 GHz **channel 6**: CSI smoke test = `makecsiparams -c 6/20`, weeny joins couldbe as transmitter.
- NEXT: `make install-firmware` (takes wlan0 off the LAN; SSH only via wlan1/.83), then makecsiparams/nexutil, tcpdump dst port 5500.

## MILESTONE 4 Oct 2026: CSI capture WORKS on pi4
- Needed fixes: python2 + `sed` shebang on nexmon/buildtools/b43-v3/debug/b43-beautifier; delete stale gen/ucode.asm after a failed first run (else patch hunks fail); BACKUP the real firmware via `cp -L` (brcm/ .bin is a symlink to cypress/cyfmac43455-sdio.bin and nexmon_csi overwrites through it). Stock fw backups on pi4: /home/pi/cyfmac43455-sdio.bin.orig (sha 8868b542...).
- `make install-firmware` only `insmod`s the patched brcmfmac.ko from the build dir. `modprobe -r brcmfmac` reverts to the stock driver (and the fw file reverted once, unexplained). To persist: back up stock module, copy brcmfmac_5.10.y-nexmon/brcmfmac.ko over /lib/modules/5.10.92-v7l+/kernel/.../brcmfmac.ko, `depmod -a`. NOT DONE yet; reboot loses it.
- Config used: `makecsiparams -c 6/20 -C 1 -N 1`; `nexutil -Iwlan0 -s500 -b -l34 -v<params>`; mon0 added; `tcpdump -i wlan0 dst port 5500` shows 274-byte UDP frames (18 hdr + 64x4). Never `pkill wpa_supplicant` (kills wlan1 SSH path); wlan0 had no supplicant.
- Ambient only ~30 pkt/s bursty. NEXT: weeny as steady transmitter on ch6, filter by its MAC (-m), capture pcap, analyse on steve.

## 4 Oct: weeny transmitter + first decode
- weeny = Pi OS Lite (Imager customised, hostname weeny-tx), 192.168.1.247, MAC b8:27:eb:b0:e3:1c, SSH port 22 (not the old honeypot 2222), joined couldbe on ch6 (freq 2437, BSSID 90:41:b2:14:b4:18, -54 dBm). Sender: `sudo ping -i 0.01 192.168.1.1 > /dev/null &` (kill duplicates).
- pi4 filter: `makecsiparams -c 6/20 -C 1 -N 1 -m b8:27:eb:b0:e3:1c`; 200 frames all from weeny at ~167 pkt/s (2 pings running). Frames 316 B in pcap (42 hdr + 274).
- Decode on steve: venv in scratchpad with `csiread` (Nexmon(f, chip='43455c0', bw=20)); 64 subcarriers, null at idx 31, DC/pilot band ~28-35 dominates heatmap -> exclude. Still-room baseline: mean-amp wobble ~4%.
- NEXT: 60 s movement test (still 20 / walk across link 20 / still 20) -> csi-move.pcap -> windowed variance. Persist patched brcmfmac.ko only after signal proven.

## RESULT 4 Oct 2026: presence/motion detection WORKS
- 90 s three-phase test (empty 30 / walk across link 30 / empty 30), ch6 20 MHz, weeny->pi4 at ~178 frames/s. Score = per-subcarrier MAD of gain-normalised amplitude over 1 s windows, DC/guard bins (27-36, <6, >58) dropped, AGC outlier frames dropped.
- Empty-room floor 0.009-0.010 (very flat, both empty stretches identical). Walking/leaving bursts 0.03-0.07, peaks ~0.11 => ~3-10x. Activity began ~8 s after the nominal 30 s mark (human timing lag), so fixed-phase stats understate it.
- Not shown: breathing/still presence (standing near the line was ambiguous), other geometry/people, drift over hours.
- Scripts: scratchpad csi_move2.py (session scratch, not saved in repo) - recreate from this description if needed.
- NEXT options: (1) persist patched brcmfmac.ko + boot-time nexutil/mon0 service; (2) live score script on steve; (3) optional /wifisense card.

## PAUSED 4 Oct 2026 (evening): pi4 UNREACHABLE after persistence reboot
- Stage A OK: reboot with only wlan1-up.service -> .83 came back by itself; Nexmon CSI firmware (d6633fdd...) survives reboot (file + loaded fw).
- Stage B done before the failing reboot: (1) backups in /home/pi/nexmon-csi-keep/ (brcmfmac43455-sdio.bin.csi, brcmfmac.ko.stock); (2) patched brcmfmac.ko copied over /lib/modules/5.10.92-v7l+/.../brcmfmac.ko + depmod -a (vermagic matched); (3) /usr/local/sbin/csi-setup.sh + csi-extractor.service enabled (After=wlan1-up); (4) `denyinterfaces wlan0` appended to /etc/dhcpcd.conf.
- After reboot: neither .83 nor .240 answers. Green LED flickers ~20 s then idles (kernel boots). Cause UNKNOWN.
- Recovery edits already on the SD's FAT partition (volume "boot"): cmdline.txt now ends with ` modprobe.blacklist=brcmfmac systemd.mask=csi-extractor.service`; still no network. Original cmdline backup: /tmp/cmdline.txt.bak on Simon's Mac (original = `console=serial0,115200 console=tty1 root=PARTUUID=9375d4f3-02 rootfstype=ext4 fsck.repair=yes rootwait`).
- Suspects: only `denyinterfaces wlan0` is still active under those edits (mechanism unclear); or something unrelated to our changes.
- NEXT: Simon was going to write a one-shot /boot/diag.sh via cmdline `systemd.run=/boot/diag.sh systemd.run_success_action=reboot systemd.unit=kernel-command-line.target` (dumps syslog/lsmod/dhcpcd.conf to /boot/diag.txt, self-removes trigger), then read diag.txt on the Mac. Fallback: mount the ext4 root on a Linux box. Also ask whether UniFi shows MAC 04:ba:36:3b:b6:28.
- When fixed: remove the blacklist/mask from cmdline.txt, then finish: live motion score on steve, weeny ping as a systemd service (dies on reboot).

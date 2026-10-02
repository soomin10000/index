# wifi_sensing — Wi-Fi CSI sensing on the pi4

Goal: test Wi-Fi sensing (presence/motion, maybe breathing) from the video
https://www.youtube.com/watch?v=oBDX_dPvq4A (content not read — YouTube fetch returned only the footer).
Status: PLAN ONLY (2 Oct 2026). Nothing bought except the dongle, nothing built.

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

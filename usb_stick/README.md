# usb_stick — bootable Tailscale-to-wacky rescue stick

Plug into any x86 PC/laptop, boot from USB, unlock, and be on the tailnet with `ssh wacky` ready.

## Decisions (30 Sep 2026)
- **Base:** Alpine Linux 3.24.2 x86_64 (BIOS + UEFI, diskless/run-from-RAM, `tailscale` in community repo).
- **Auth:** tagged persistent node (`tag:usbstick`), tailscaled state on a LUKS partition (passphrase at boot). Tagged nodes don't expire; revoke in admin console if the stick is lost.
- **Wacky access:** Tailscale SSH enabled on wacky (`tailscale set --ssh`), so the stick holds no SSH private key.
- **ACL:** `tag:usbstick` may reach only `wacky:22`. Must be added in the Tailscale admin console (not done yet).
- **Targets:** ordinary x86 PCs/laptops with Secure Boot off. Not Apple Silicon (impossible), not Secure Boot / T2 Macs (out of scope).
- **Extras:** `linux-firmware` for Wi-Fi, `iwd`, text browser (`w3m`) for captive portals. Tailscale falls back to DERP over 443 if UDP is blocked.

## Layout (planned)
- p1 ESP/boot (FAT32): Alpine kernel + initramfs + apkovl
- p2 LUKS2 ext4: `/var/lib/tailscale` (node identity), wifi profiles

## Build environment on steve
Missing: docker/podman, qemu, xorriso. Present: cryptsetup, mksquashfs, bwrap, fakeroot.
Loop devices/cryptsetup need root and steve's sudo needs a password, so image assembly is run interactively.
To test without hardware: `sudo apt install qemu-system-x86 xorriso ovmf`, then boot the image with QEMU.
Flash from the Mac (steve is a VM with no USB stick).

## TODO
1. Simon: create `tag:usbstick` + ACL in Tailscale admin console; create a tagged auth key (one use, short expiry, only to enrol the stick once).
2. Simon: run `tailscale set --ssh` on wacky.
3. Install qemu/xorriso/ovmf on steve.
4. Write `build.sh` (partition, LUKS, install Alpine, apkovl, first-boot enrol).
5. Test in QEMU, then on a real spare laptop.

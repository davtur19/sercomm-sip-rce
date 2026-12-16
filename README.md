# Sercomm vgw_app SIP Proxy-Authenticate stack overflow

A pre-authenticated stack overflow in Sercomm's `vgw_app` SIP daemon gives root command execution from the LAN. Confirmed on the Vodafone Power Station VOX30. The same daemon ships in other Sercomm firmware.

> **Vodafone is in breach of the GPL.** The source for the GPL components in
> the VOX30 firmware has not been provided despite requests sent in 2024 and
> September 2026 (in 2018 the source was still provided). The address in the
> Open Source notice (`vox-gpl-vodafone@vodafone.com`) is inactive. Details:
> [GPL.md](GPL.md).

## Vulnerability details

- CVE: pending request to MITRE CNA-LR
- Vendor: Sercomm Corporation
- Component: `vgw_app` SIP/VoIP daemon, UDP `:5060`
- Confirmed device: Vodafone Power Station VOX30 (Sercomm SHG3000 platform)
- Confirmed firmware: `XS_3.9.00.05` (root RCE); `XS_4.1.00.16` (same bug; the 3.9 gadget does not work there, so it crashes; RCE is presumed but not demonstrated)
- Fixed firmware: `XS_4.4.01.04`, probably (observed on a second VOX30 after the report; Sercomm gave no information about the fixed version)
- Source code: GPL components not provided (see [GPL.md](GPL.md)); `vgw_app` is proprietary and not part of the GPL offer
- Weakness: CWE-121 stack-based buffer overflow
- Impact: root command execution
- Attack vector: LAN, no authentication; WAN on some ISP units (seen on Shodan with SIP exposed on the WAN)
- CVSS 3.1: 8.8 High (`AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)

## Summary

`vgw_app` parses inbound SIP before digest authentication. The `Proxy-Authenticate` handler derives a copy length from the first space in the header value and passes it to `strncpy()` against a 12-byte stack buffer. The function has no canary and the saved return address sits 48 bytes past the buffer, so a 51-byte value overwrites the low three bytes of the saved PC.

The binary is non-PIE with an executable stack. The three-byte overwrite reaches a gadget that calls `system()` with the raw datagram, which the parse thread copied onto its stack. `/bin/sh` runs the packet as a script, as root.

The only pre-parse gate is a source-subnet check, so the confirmed vector is the LAN. One unauthenticated UDP datagram is enough. Vodafone ships the device with SIP :5060 answering on the LAN without authentication. Units from other ISPs running the same daemon were also seen on Shodan with the SIP port exposed on the WAN side. The flaw is in the daemon; the VOX30 is the confirmed device. A VD625 sample contains the same daemon and parser strings, though the overflow was not verified there. VOX25 (Vodafone Station Revolution) uses Asterisk/`chan_sip` and is not affected.

## Background

Vodafone did not provide the GPL source for the open-source components in the VOX30 builds (see [GPL.md](GPL.md)). I dumped the firmware from my own units because I wanted to unlock the modem and use it as a normal router. The NAND flash was desoldered and read directly with an external programmer, then resoldered. The dump provided the proprietary `vgw_app` binary analyzed here, and the Proxy-Authenticate overflow came out of that analysis.

## Affected devices

Confirmed:

- Vodafone Power Station (VOX30), `XS_3.9.00.05`: root RCE.
- Vodafone Power Station (VOX30), `XS_4.1.00.16`: same bug, crash, RCE not demonstrated.
- Sercomm confirmed the Vodafone Power Station (VOX30 WiFi 5) and Vodafone-H-500-s.

Same daemon in a local sample, overflow not verified:

- VD625 (MIPS big-endian, 2013).

Likely, not verified:

- SHG3060 (TIM), THG3000 (Technicolor), Home&Life HUB (Wind Tre).

Not affected:

- VOX25 (Vodafone Station Revolution; OpenRG, Asterisk/`chan_sip`).

## Timeline

See [DISCLOSURE.md](DISCLOSURE.md).

## Repository contents

- [docs/01-lab-setup.md](docs/01-lab-setup.md): lab topology, VLANs, dnsmasq, SIP checks.
- [docs/02-vulnerability-analysis.md](docs/02-vulnerability-analysis.md): root cause, stack layout, gadget, firmware differences.
- [docs/03-exploitation.md](docs/03-exploitation.md): runbook and exploit script.
- [docs/04-post-exploitation.md](docs/04-post-exploitation.md): persistence and access on the test unit.
- [DISCLOSURE.md](DISCLOSURE.md): vendor timeline.
- [GPL.md](GPL.md): source availability.
- [scripts/vgw_app_rce.py](scripts/vgw_app_rce.py): exploit driver.
- [scripts/vgw_pwn_minimal.py](scripts/vgw_pwn_minimal.py): minimal single-shot exploit.
- [tools/rev_shell.c](tools/rev_shell.c): ARM reverse shell source.
- [configs/](configs/): lab configuration.

## Mitigation

- Update to the fixed firmware. Ask the ISP for the version.
- Do not expose SIP/UDP 5060 to untrusted networks; segment the LAN.
- The issue is pre-authenticated; changing the web password does not help.

## GPL and source availability

Under GPLv2 section 3 and GPLv3 section 6, Vodafone must provide the
corresponding source for the GPL components in the firmware, or a working
written offer. It has not: the address in the Open Source notice
(`vox-gpl-vodafone@vodafone.com`) has been inactive for over a year; the 2018
request for `XS_3.9.00.05` was fulfilled, but the 2024 request and the
September 2026 final reminder were not; Sercomm was also asked in 2026, and
Vodafone received a formal request by PEC (certified email) without providing
the sources.

This obligation covers the GPL components only. `vgw_app` is proprietary
Sercomm code, so its source is not part of the offer, but the GPL parts still
have to be provided and they were not. Verifying the `XS_4.4.01.04` fix would
require the 4.4 firmware image (the `vgw_app` binary, not the GPL source),
which was not available.

See [GPL.md](GPL.md) for the details.

## Disclaimer

All testing was performed on my own hardware. No ISP infrastructure or third-party devices were accessed. Do not use the exploit on devices you do not own.

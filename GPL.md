# GPL compliance and source availability

This is a licensing issue, separate from the security disclosure.

The VOX30 firmware includes GPLv2 and GPLv3 components: the Linux kernel,
BusyBox, dnsmasq, iptables, ebtables, Samba, miniupnpd, netcat, OpenSSH and
others. The Open Source notice in the device gives
`vox-gpl-vodafone@vodafone.com` as the source request address. `vgw_app` is
proprietary Sercomm code and is not part of the GPL offer.

Requests were sent in 2024 and 2026:

1. VOX30 (Vodafone Power Station) `XS_4.1.00.16`, hardware VOX30v1
2. VOX25 (Vodafone Station Revolution) OpenRG `5.4.8.1.402`, build `RG-5_4_8_1_327_1-VOX_2.5_IT_main`

In 2018 the source for `XS_3.9.00.05` was still provided on request.

The requests cover the kernel source with the build `.config`, all GPL/LGPL
components listed in the Open Source notice, the toolchain and build scripts,
and the upstream patches. Sercomm was also asked directly in 2026.

- The 2018 request for `XS_3.9.00.05` was fulfilled.
- The 19 November 2024 request and the 3 September 2026 final reminder were
  not fulfilled. The request had been pending for over 18 months.
- The address in the firmware has been inactive for over a year. The vendor's
  Open Source page states a three-year offer, but the only named channel is
  inactive.
- The only reply, 5 September 2026, came from an unrelated customer-care
  mailbox. It asked for customer name, tax code and SIM holder details plus a
  registered letter to a post office box. The objection sent the same day
  received no reply.
- Sercomm PSIRT stated it could not find the Vodafone GPL contact and was
  looking into providing the source directly. Nothing has been received.
- A formal source request was also sent to Vodafone by PEC (certified email).
  The sources were not provided.
- The 3 September 2026 reminder stated that non-compliance would be reported
  to gpl-violations.org and the FSF, to AGCOM and consumer associations, and
  that the correspondence would be published.

Under GPLv2 section 3 and GPLv3 section 6, distributing the binaries requires
the corresponding source or a valid written offer whose channel is reachable.
That obligation has not been met for the builds above.

The missing source is why I dumped the firmware from my own units: I wanted to
unlock the modem and use it as a normal router. The NAND flash was desoldered
and read with an external programmer, then resoldered. The dump provided the
proprietary `vgw_app` binary, and the overflow was found in it. The
`XS_4.4.01.04` fix cannot be compared statically because the `vgw_app` binary
from 4.4 is not available; the GPL source would not help, since `vgw_app` is
not part of it. 4.4 is the fixed version seen on retail units; it was not
verified statically.

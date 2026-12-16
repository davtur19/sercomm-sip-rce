# Disclosure timeline

All dates are 2026; times are omitted.

| Date | Event |
|---|---|
| Sep 3 | First contact with Sercomm PSIRT (`psirt@sercomm.com`). |
| Sep 4 | Sercomm asks for product, version and details. Full technical report and PoC sent the same day. |
| Sep 4 | Sercomm acknowledges the report. |
| Sep 8 | Sercomm confirms the issue on Vodafone VOX 30 WiFi 5 and Vodafone-H-500-s, and requests 90 days before public disclosure. Sercomm also states that it does not normally request CVE IDs, and suggests that the researcher reserve one and forward Sercomm's confirmation to MITRE. |
| Oct 8 | Sercomm reports that the root cause was identified and a fix is in testing. |
| Oct 23 | Sercomm reports that the firmware is being released to its customer. |
| Dec 16 | Sercomm reports that the fix has been patched and delivered, and confirms that the CVE can be submitted. |

The 90-day window requested on Sep 8 ended on Dec 7. This repository is
published after the window and after the vendor confirmed that the fix had
been delivered.

## Vendor statements

Quoted from the Sercomm PSIRT email thread. The individual sender's name is
omitted.

> Our R&D just confirmed this vulnerability exist on old models, Vodafone VOX
> 30 WiFi 5 and Vodafone-H-500-s. Due to Sercomm is ODM, we need align with our
> customer of the release schedule, and deploy time. Please grant 90 days for
> us to investigate, remediate, release fixes, and deploy for the reported
> issue before any broader public disclosure.

> We found the root cause and fixed the issue. Currently, we are in testing
> stage and are negotiating with customer about the timeline to make the
> formal release.

> we already patched and delivered the firmware. I don't get the feedback for
> whether new firmware already deployed, but i think you may submit the CVE.

The full email thread is available to MITRE and to the vendor on request.

## Notes

- The report covered one vulnerability: the `Proxy-Authenticate` stack
  overflow in `vgw_app` on `XS_3.9.00.05`.
- The `XS_4.1.00.16` unit was tested separately. The same input crashes the
  daemon, but no code execution was demonstrated.
- A second VOX30 unit, running `XS_4.4.01.04`, was observed after the report.
  It is newer than the vulnerable builds and is the fixed version seen on
  retail units. The proprietary `vgw_app` binary from 4.4 was not available,
  so the fix could not be verified statically (see [GPL.md](GPL.md)).

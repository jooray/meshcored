# Security policy

## Supported versions

meshcored has no releases yet. Fixes go to `main`; once there are releases, only the latest one is
supported.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability
reporting: the **Security** tab of this repository, then **Report a vulnerability**.

A useful report says which part is affected, what an attacker can do and from where (another
local user, a local process, a web page, a radio packet), and how to reproduce it. A report
without a working exploit is welcome.

This is a volunteer project. We answer as soon as we can, and ask for a chance to fix the problem
before it is disclosed. If you hear nothing for 90 days, follow up or disclose at your discretion.

## Scope

In scope:

- Reaching the radio without an approved pairing, or with fewer permissions than an action needs
  (for example raw packets without the `raw` permission).
- Reaching the Local API or the status endpoint from a browser or from another machine.
- Crashing or wedging the daemon with Local API messages or with packets received over the air.
- Secrets (client keys, message contents) ending up in logs or in files other users can read.

Out of scope:

- Anything that needs the privileges of the user who runs meshcored; that user owns the radio.
- Jamming and other attacks on the radio layer, and weaknesses of the MeshCore protocol or
  firmware itself (report those to [MeshCore](https://github.com/meshcore-dev/MeshCore)).
- Advisories in dependencies with no path to exploitation in meshcored.

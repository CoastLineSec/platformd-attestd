# Protected Reads

The [`io.platformd.Attest`](../src/attest/io.platformd.Attest.varlink) interface
provides access to a resource selected by the administrator. The application
selects neither the verifier nor the resource URL. See
[platformd-attestd(8)](../man/platformd-attestd.xml) for the verifier profile.

## Request

Open a new connection to `/run/platformd-attestd/io.platformd.Attest` for each
operation. Call `Read()` with `profile` set to `protected-read` and `more` set
to true. Do not pipeline requests.

The broker checks the peer UID and resolves the peer's session through
logind. Only active, local X11 and Wayland user sessions reported as unlocked
are eligible. If the process has no session, its owner UID must match the peer
UID and exactly one session must be eligible. These checks identify a user
and session, not an application.

## Verification

The broker checks the verifier's challenge against the configured attestation
key and audience and the selected UID and session. It passes the challenge,
audience and operation digest to platformd-verifyd.

After successful verification the broker waits for a matching event in the
measured runtime log of platformd-trustd. It sends a challenge-bound token
to the verifier over the same TLS connection. The token includes the retained
runtime history, not just the event for this request. Measurement of the
event does not establish which PAM module authenticated the user.

The verifier appraises the evidence and authorizes the operation. Neither
the token nor the authentication response is returned to the application.

## Replies

Intermediate replies carry a `message` for display. They do not request input.
Only a final reply with `status` set to `granted` contains the resource in
`dataBase64`. The decoded resource must be non-empty and no larger than 1 MiB.

Close the connection to cancel the request. Treat `io.platformd.Attest.Denied`
or disconnection without a final reply as failure. The broker rechecks the
peer and session before returning the resource. The 100 s request deadline
includes time spent suspended.

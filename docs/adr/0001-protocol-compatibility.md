# ADR 0001: published protocols never change and are supported forever

- Status: accepted
- Date: 2026-11-29

## Context

OpenVNC is a free tool meant for companies. Hosts, viewers and management
servers are updated at different times, sometimes years apart. A change that
breaks an older peer strands computers that nobody can reach to update.

It has already happened once: a host started sending a message before
`DISPLAY_INFO`, and file transfer stopped working in every installed viewer.

## Decision

1. **A published protocol is immutable.** Published means released from
   `main`. This covers the native protocol, every OpenVNC extension of RFB,
   the discovery datagrams and the management server API. Messages, fields,
   their order, their meaning and their numbers do not change.
2. **It is supported forever.** Code that speaks a published version is not
   removed.
3. **Changes are additions.** A new optional feature is a new capability,
   message or encoding number, used only after the other side announced it.
   An incompatible change is a new protocol version, negotiated, living next
   to the old ones.
4. **Insecure versions are flagged, not removed.** The version gets a security
   advisory in [`docs/advisories`](../advisories/README.md) and is listed in
   the code. Whoever connects with it sees a warning with a link to the
   advisory. An administrator may refuse it by configuration; the default
   keeps it working.
5. **Numbers are never reused**, including those of features that were
   abandoned.

## Consequences

- Design mistakes stay. Review the wire format before releasing it.
- Every protocol change needs a test with the exact bytes (a frozen vector).
  Changing an existing vector means the change is not allowed.
- A peer released before an advisory cannot know about it: the warning comes
  from whichever side is up to date. There is no online check.

## Scope of the current versions

| Protocol | Version | Frozen |
|---|---|---|
| RFB | 3.3, 3.7, 3.8 (public standard) | yes |
| OpenVNC RFB extensions | game mode (0.11.0), sound (first release that ships it) | yes, once released |
| Native protocol | `0`, draft ([RFC 0001](../RFC/0001-native-protocol.md)) | released messages: yes |

The native protocol was published as an unstable draft. From this decision on,
what has been released follows the rules above. Version `1` will be its first
version declared stable.

## Version numbers

The protocol version is independent from the product version. The native
protocol carries a single integer: there is no minor version, because
compatible additions are negotiated as capabilities.

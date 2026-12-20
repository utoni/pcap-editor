# A PCAP editor suited for my purposes

Don't expect stability or anything else.
This project is most likely only used by myself.

## nDPId

nDPId is embedded and linked into the editor. `Analyze -> Analyze with nDPId` runs it on the
current packets and shows its JSON events in a tree; selecting an event selects the packet with the same `packet_id`.

Building libnDPI requires `autoconf automake libtool` and `libpcap-dev`.

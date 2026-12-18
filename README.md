# A PCAP editor suited for my purposes

Don't expect stability or anything else.
This project is most likely only used by myself.

## nDPId

nDPId is embedded (`NO_MAIN`) and linked into the editor. `Analyze -> Analyze with nDPId` runs it on the
current packets and shows its JSON events in a tree; selecting an event selects the packet with the same `packet_id`.

Clone with `git clone --recursive` (or `git submodule update --init --recursive nDPId PcapPlusPlus`).
Building libnDPI requires `autoconf automake libtool` and `libpcap-dev`.

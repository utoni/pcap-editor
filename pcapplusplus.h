#ifndef PCAPPLUSPLUS_H
#define PCAPPLUSPLUS_H

#include <deque>
#include <Packet.h>
#include <PcapFileDevice.h>
#include <qstring.h>

// Classic PCAP reader that exposes the stream position. libpcap reads the file itself, so this also
// reflects packets skipped by a BPF filter, which the packet count alone does not.
// std::deque keeps elements in place on growth; RawPacket has no move constructor, so a vector would copy all data.
using RawPacketList = std::deque<pcpp::RawPacket>;

class PcapProgressReader : public pcpp::PcapFileReaderDevice
{
public:
    using pcpp::PcapFileReaderDevice::PcapFileReaderDevice;
    // Bytes read from the file so far, or -1 if the file is not open.
    long long streamPosition() const;
};

class PcapPlusPlus
{
public:
    explicit PcapPlusPlus(std::string fileName);
    ~PcapPlusPlus();
    bool openPcap();
    void closePcap();
    void clearPackets();
    // Destroys the instance on a background thread; freeing a large capture is slow.
    static void destroyAsync(PcapPlusPlus *ppp);
    bool setFilter(QString filter);
    bool processPacket(pcpp::Packet & packet);
    // Split for background loading: readRawPacket() only touches the reader and may run on a worker thread,
    // appendRawPacket() only touches the packet vectors and must run on the GUI thread.
    bool readRawPacket(pcpp::RawPacket & rawPacket);
    void appendRawPacket(pcpp::RawPacket && rawPacket, pcpp::Packet & packet);
    // Stream position of the file reader; call from the thread that reads packets.
    qint64 readStreamPosition() const;
    // Progress published by the reader thread; used by getBytesLoaded() on the GUI thread.
    void setStreamPosition(qint64 position) { streamPosition = position; }
    pcpp::RawPacket& getRawPacket(size_t index);
    pcpp::Packet& getParsedPacket(size_t index);
    pcpp::LinkLayerType getLinkLayer();
    RawPacketList::iterator rawPacketsBegin();
    RawPacketList::iterator rawPacketsEnd();
    std::deque<pcpp::Packet>::iterator parsedPacketsBegin();
    std::deque<pcpp::Packet>::iterator parsedPacketsEnd();
    bool randomizeEth(size_t index, bool isSourceEth);
    bool randomizeIp(size_t index, bool isSourceIp);
    bool randomizePort(size_t index, bool isSourcePort);
    bool setEth(size_t index, const std::string & eth, bool isSourceIp);
    bool setIp(size_t index, const std::string & ip, bool isSourceIp);
    bool setPort(size_t index, const std::string & port, bool isSourceIp);
    void fixupHeaders(size_t index);
    bool getPcapStatistics(pcpp::IFileDevice::PcapStats & stats);
    double getFirstPacketTimestamp() { return firstPacketTs; }
    const RawPacketList & getRawPackets() const { return rawPackets; }
    // Approximate progress: bytes of the PCAP file consumed by the loaded packets, and the file size.
    // Bytes of the file read so far (exact for classic PCAP, estimated otherwise).
    qint64 getBytesLoaded() const;
    bool isFiltered() const { return filtered; }
    qint64 getFileSize() const { return fileSize; }

    static const pcpp::Layer *getFirstLayer(const pcpp::Packet & packet);
    static QString getProtocolTypeAsString(pcpp::ProtocolType protocolType);
    static std::tuple<QString, QString> getEthTuple(const pcpp::Packet & packet);
    static std::tuple<QString, QString> getIpTuple(const pcpp::Packet & packet);
    static std::tuple<uint16_t, uint16_t> getLayer4Tuple(const pcpp::Packet & packet);

private:
    double firstPacketTs = 0;
    qint64 bytesLoaded = 0;
    qint64 streamPosition = -1;
    bool filtered = false;
    PcapProgressReader *progressReader = nullptr;
    qint64 fileSize = 0;
    pcpp::IFileReaderDevice *reader = nullptr;
    RawPacketList rawPackets;
    std::deque<pcpp::Packet> parsedPackets;
};

#endif // PCAPPLUSPLUS_H

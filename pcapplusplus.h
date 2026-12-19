#ifndef PCAPPLUSPLUS_H
#define PCAPPLUSPLUS_H

#include <Packet.h>
#include <PcapFileDevice.h>
#include <qstring.h>

// Classic PCAP reader that exposes the stream position. libpcap reads the file itself, so this also
// reflects packets skipped by a BPF filter, which the packet count alone does not.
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
    bool setFilter(QString filter);
    bool processPacket(pcpp::Packet & packet);
    pcpp::RawPacket& getRawPacket(size_t index);
    pcpp::Packet& getParsedPacket(size_t index);
    pcpp::LinkLayerType getLinkLayer();
    std::vector<pcpp::RawPacket>::iterator rawPacketsBegin();
    std::vector<pcpp::RawPacket>::iterator rawPacketsEnd();
    std::vector<pcpp::Packet>::iterator parsedPacketsBegin();
    std::vector<pcpp::Packet>::iterator parsedPacketsEnd();
    bool randomizeEth(size_t index, bool isSourceEth);
    bool randomizeIp(size_t index, bool isSourceIp);
    bool randomizePort(size_t index, bool isSourcePort);
    bool setEth(size_t index, const std::string & eth, bool isSourceIp);
    bool setIp(size_t index, const std::string & ip, bool isSourceIp);
    bool setPort(size_t index, const std::string & port, bool isSourceIp);
    void fixupHeaders(size_t index);
    bool getPcapStatistics(pcpp::IFileDevice::PcapStats & stats);
    double getFirstPacketTimestamp() { return firstPacketTs; }
    const std::vector<pcpp::RawPacket> & getRawPackets() const { return rawPackets; }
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
    bool filtered = false;
    PcapProgressReader *progressReader = nullptr;
    qint64 fileSize = 0;
    pcpp::IFileReaderDevice *reader = nullptr;
    std::vector<pcpp::RawPacket> rawPackets;
    std::vector<pcpp::Packet> parsedPackets;
};

#endif // PCAPPLUSPLUS_H

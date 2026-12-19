#ifndef NDPIDRUNNER_H
#define NDPIDRUNNER_H

#include <QByteArray>
#include <QObject>
#include <QString>

#include <PcapFileDevice.h>
#include <RawPacket.h>

#include <thread>
#include <vector>

// Runs the embedded nDPId on a copy of the given packets without blocking the GUI thread.
// Two worker threads are used: one writes a temporary PCAP and runs nDPId, the other
// collects the length-prefixed JSON messages from the pipe nDPId writes into.
class NDPIdRunner : public QObject
{
    Q_OBJECT

public:
    explicit NDPIdRunner(QObject *parent = nullptr);
    ~NDPIdRunner();

    // The packets are read from a background thread until `finished` is emitted; they must not be
    // modified or destroyed in the meantime. Returns false if the pipe or a thread could not be created.
    bool start(const std::vector<pcpp::RawPacket> &packets, pcpp::LinkLayerType linkType);
    QString errorString() const { return error; }

signals:
    // jsonLines: one JSON message per line. error is empty on success.
    void finished(const QByteArray &jsonLines, const QString &error);

private:
    void analyze(const std::vector<pcpp::RawPacket> &packets, pcpp::LinkLayerType linkType, int writeFd);
    void collect(int readFd);

    const std::vector<pcpp::RawPacket> *packets = nullptr;
    std::thread analyzer;
    std::thread collector;
    QString error;
    QString analysisError;
    int analysisRc = 1;
};

#endif // NDPIDRUNNER_H

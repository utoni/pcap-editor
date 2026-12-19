#include "ndpidrunner.h"

#include <QDir>
#include <QTemporaryFile>

#include <cerrno>
#include <cstring>
#include <unistd.h>

extern "C" {
#include "ndpid_embed.h"
}

// nDPId prefixes every JSON message with its length as NETWORK_BUFFER_LENGTH_DIGITS decimal digits.
static constexpr int LENGTH_DIGITS = 5;

NDPIdRunner::NDPIdRunner(QObject *parent)
    : QObject(parent)
{
}

NDPIdRunner::~NDPIdRunner()
{
    // The collector emits `finished` only after the analyzer has ended, so joining it is enough.
    if (collector.joinable())
        collector.join();
    if (analyzer.joinable())
        analyzer.join();
}

bool NDPIdRunner::start(std::vector<pcpp::RawPacket> packets, pcpp::LinkLayerType linkType)
{
    int fds[2];
    if (pipe(fds) != 0) {
        error = tr("Could not create pipe: %1").arg(QString::fromLocal8Bit(strerror(errno)));
        return false;
    }

    try {
        analyzer = std::thread([this, pkts = std::move(packets), linkType, wfd = fds[1]]() mutable {
            analyze(std::move(pkts), linkType, wfd);
        });
        collector = std::thread([this, rfd = fds[0]]() { collect(rfd); });
    } catch (const std::exception &e) {
        error = tr("Could not start nDPId thread: %1").arg(e.what());
        close(fds[0]);
        close(fds[1]);
        return false;
    }
    return true;
}

void NDPIdRunner::analyze(std::vector<pcpp::RawPacket> packets, pcpp::LinkLayerType linkType, int writeFd)
{
    QTemporaryFile tmp(QDir::temp().filePath("pcap-editor-XXXXXX.pcap"));
    if (!tmp.open()) {
        analysisError = tr("Could not create temporary PCAP file.");
        close(writeFd);
        return;
    }
    const QString tmpName = tmp.fileName();
    tmp.close();

    {
        pcpp::PcapFileWriterDevice pcapWriter(tmpName.toStdString(), linkType);
        if (!pcapWriter.open()) {
            analysisError = tr("Could not write temporary PCAP file.");
            close(writeFd);
            return;
        }
        for (auto &packet : packets)
            pcapWriter.writePacket(packet);
        pcapWriter.flush();
        pcapWriter.close();
    }

    // ndpid_embed_run() closes writeFd, which ends the collector's read loop.
    analysisRc = ndpid_embed_run(tmpName.toLocal8Bit().constData(), writeFd);
    if (analysisRc != 0)
        analysisError = tr("nDPId failed to process the packets.");
}

void NDPIdRunner::collect(int readFd)
{
    QByteArray buffer;
    QByteArray output;
    char chunk[65536];

    for (;;) {
        const ssize_t n = read(readFd, chunk, sizeof(chunk));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;

        buffer.append(chunk, static_cast<int>(n));

        // Parse from an offset and compact once, so large outputs stay linear.
        int pos = 0;
        while (buffer.size() - pos >= LENGTH_DIGITS) {
            bool ok = false;
            const int len = buffer.mid(pos, LENGTH_DIGITS).toInt(&ok);
            if (!ok || len <= 0) {
                // Out of sync, drop what we have.
                buffer.clear();
                pos = 0;
                break;
            }
            if (buffer.size() - pos < LENGTH_DIGITS + len)
                break;

            output.append(buffer.mid(pos + LENGTH_DIGITS, len).trimmed());
            output.append('\n');
            pos += LENGTH_DIGITS + len;
        }
        if (pos > 0)
            buffer.remove(0, pos);
    }
    close(readFd);

    if (analyzer.joinable())
        analyzer.join();

    emit finished(output, analysisRc == 0 ? QString() : analysisError);
}

#ifndef NDPIDRUNNER_H
#define NDPIDRUNNER_H

#include <QByteArray>
#include <QObject>
#include <QSocketNotifier>
#include <QString>

#include <thread>

// Runs the embedded nDPId on a PCAP file in a worker thread. nDPId writes its
// length-prefixed JSON messages into a pipe which is drained from the Qt event loop.
class NDPIdRunner : public QObject
{
    Q_OBJECT

public:
    explicit NDPIdRunner(QObject *parent = nullptr);
    ~NDPIdRunner();

    // Returns false (and sets errorString) if the pipe or worker thread could not be created.
    bool start(const QString &pcapFile);
    QString errorString() const { return error; }

signals:
    // jsonLines: one JSON message per line. error is empty on success.
    void finished(const QByteArray &jsonLines, const QString &error);

private:
    void onReadable();
    void parseFrames();
    void finish();

    QSocketNotifier *notifier = nullptr;
    std::thread worker;
    int readFd = -1;
    int workerResult = 1;
    QString error;
    QByteArray buffer;
    QByteArray output;
    bool done = false;
};

#endif // NDPIDRUNNER_H

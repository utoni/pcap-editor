#include "ndpidrunner.h"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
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
    // The worker blocks on a full pipe until we read; closing it makes its writes fail so it can end.
    delete notifier;
    notifier = nullptr;
    if (readFd >= 0)
        close(readFd);
    if (worker.joinable())
        worker.join();
}

bool NDPIdRunner::start(const QString &pcapFile)
{
    int fds[2];
    if (pipe(fds) != 0) {
        error = tr("Could not create pipe: %1").arg(QString::fromLocal8Bit(strerror(errno)));
        return false;
    }
    readFd = fds[0];
    fcntl(readFd, F_SETFD, FD_CLOEXEC);
    fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    // A closed reader must not kill the whole application via SIGPIPE.
    signal(SIGPIPE, SIG_IGN);

    notifier = new QSocketNotifier(readFd, QSocketNotifier::Read, this);
    connect(notifier, &QSocketNotifier::activated, this, [this]() { onReadable(); });

    const QByteArray file = pcapFile.toLocal8Bit();
    const int writeFd = fds[1];
    try {
        worker = std::thread([this, file, writeFd]() {
            workerResult = ndpid_embed_run(file.constData(), writeFd);
        });
    } catch (const std::exception &e) {
        error = tr("Could not start nDPId thread: %1").arg(e.what());
        close(fds[1]);
        return false;
    }
    return true;
}

void NDPIdRunner::onReadable()
{
    char buf[65536];
    const ssize_t n = read(readFd, buf, sizeof(buf));
    if (n > 0) {
        buffer.append(buf, static_cast<int>(n));
        parseFrames();
    } else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
        // EOF: nDPId finished and closed its end.
        finish();
    }
}

void NDPIdRunner::parseFrames()
{
    while (buffer.size() >= LENGTH_DIGITS) {
        bool ok = false;
        const int len = buffer.left(LENGTH_DIGITS).toInt(&ok);
        if (!ok || len <= 0) {
            // Out of sync, drop what we have.
            buffer.clear();
            return;
        }
        if (buffer.size() < LENGTH_DIGITS + len)
            return;

        output.append(buffer.mid(LENGTH_DIGITS, len).trimmed());
        output.append('\n');
        buffer.remove(0, LENGTH_DIGITS + len);
    }
}

void NDPIdRunner::finish()
{
    if (done)
        return;
    done = true;
    notifier->setEnabled(false);
    if (worker.joinable())
        worker.join();
    close(readFd);
    readFd = -1;

    emit finished(output, workerResult == 0 ? QString() : tr("nDPId failed to process the packets."));
}

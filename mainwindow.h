#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <atomic>
#include <functional>
#include <memory>
#include <thread>
#include <vector>
#include <QAbstractItemView>
#include <QElapsedTimer>
#include <QMainWindow>
#include <QMenu>

#include "bytewindow.h"
#include "pcapplusplus.h"
#include "qhexedit2/src/qhexedit.h"

class NDPIdRunner;

QT_BEGIN_NAMESPACE
namespace Ui { class MainWindow; }
QT_END_NAMESPACE

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();
    pcpp::RawPacket* currentSelectedPacket();
    pcpp::RawPacket* rawPacketAt(int row);
    void setEditorData(const pcpp::RawPacket *rawPacket);
    ssize_t currentSelectedRow();
    bool addTableRow();
    bool updateTableRow(size_t index);

private:
    void closeEvent(QCloseEvent *bar);
    bool eventFilter(QObject *obj, QEvent *event);
    void updateStatusBarMessage(const QString & message);
    void clearTableAsync(std::function<void()> done);
    void setAnalysisLocked(bool locked);
    void updateMenuState();
    void startLoading();
    void consumeBatch(std::shared_ptr<RawPacketList> batch, qint64 streamPosition);
    void finishLoading();
    void runNDPId();

    struct {
        QMenu menu;
        QAction randomize;
    } tableContextMenu;

    struct {
        QMenu contextMenu;
        QAction prependBytes;
        QAction appendBytes;
        QAction deleteBytes;
        QAction deleteSelection;
        QHexEdit editor;
        ByteWindow *bytewindow = nullptr;
    } myHexEdit;

    struct {
        int x;
        int y;
    } mouse;

    struct {
        bool backspace;
    } keyboard;

    Ui::MainWindow *ui = nullptr;
    QString statusbarMessage;
    PcapPlusPlus *ppp = nullptr;
    std::atomic<bool> isAboutToClose = false;
    std::atomic<bool> isProcessing = false;
    bool isEditorUpdating = false;
    bool isAnalyzing = false;
    bool isReloading = false;
    std::thread loadThread;
    std::atomic<bool> loadStop = false;
    std::atomic<int> pendingBatches = 0;
    QElapsedTimer loadStatusTimer;
    NDPIdRunner *ndpidRunner = nullptr;
    QAbstractItemView::EditTriggers savedEditTriggers;

signals:
    void processPcap();
    void onPacketAvailable();
};
#endif // MAINWINDOW_H

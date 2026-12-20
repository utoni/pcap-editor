#include <qfiledialog.h>
#include <QElapsedTimer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMouseEvent>
#include <QTimer>
#include <algorithm>
#include <chrono>
#include <vector>

#include "jsonviewer.h"
#include "mainwindow.h"
#include "ndpidrunner.h"
#include "ui_mainwindow.h"

namespace {

QString loadingProgressMessage(const PcapPlusPlus *ppp)
{
    constexpr double MiB = 1024.0 * 1024.0;
    const double loaded = ppp->getBytesLoaded() / MiB;
    const double total = ppp->getFileSize() / MiB;
    const double percent = ppp->getFileSize() > 0 ? 100.0 * ppp->getBytesLoaded() / ppp->getFileSize() : 0.0;
    if (ppp->isFiltered())
        return MainWindow::tr("Filtering PCAP: %1 matching packets, %2 of %3 MiB read (%4%)")
            .arg(static_cast<qulonglong>(ppp->getRawPackets().size()))
            .arg(loaded, 0, 'f', 1)
            .arg(total, 0, 'f', 1)
            .arg(percent, 0, 'f', 0);
    return MainWindow::tr("Loading PCAP: %1 packets, %2 of %3 MiB (%4%), %5 MiB remaining")
        .arg(static_cast<qulonglong>(ppp->getRawPackets().size()))
        .arg(loaded, 0, 'f', 1)
        .arg(total, 0, 'f', 1)
        .arg(percent, 0, 'f', 0)
        .arg(std::max(0.0, total - loaded), 0, 'f', 1);
}

QString ndpidSummary(const QByteArray &out)
{
    const qsizetype events = out.count('\n');
    const qsizetype flows = out.count(QByteArrayLiteral("\"flow_event_name\":\"new\""));
    // The first message is the daemon init event, which carries the version information.
    QJsonParseError err;
    const QJsonObject init = QJsonDocument::fromJson(out.left(out.indexOf('\n')), &err).object();
    return MainWindow::tr("nDPId: %1 events, %2 new flows (nDPId %3, nDPI %4, API %5)")
        .arg(static_cast<qlonglong>(events))
        .arg(static_cast<qlonglong>(flows))
        .arg(init.value("version").toString())
        .arg(init.value("ndpi_version").toString())
        .arg(init.value("ndpi_api_version").toInt());
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , tableContextMenu()
    , myHexEdit()
    , ui(new Ui::MainWindow)
    , statusbarMessage()
{
    if (!ui)
        throw std::runtime_error("UI - MainWindow: not enough memory available");

    ui->setupUi(this);
    ui->gridLayout->addWidget(&myHexEdit.editor);
    // Fill the window width with as many bytes per line as fit.
    myHexEdit.editor.setDynamicBytesPerLine(true);
    ui->tableWidget->setContextMenuPolicy(Qt::CustomContextMenu);
    ui->tableWidget->setMouseTracking(true);
    qApp->installEventFilter(this);

    mouse.x = -1;
    mouse.y = -1;
    keyboard.backspace = false;

    const auto& ends_with = [](QString const & value, QString const & ending)
    {
        if (ending.size() > value.size()) return false;
        return std::equal(ending.rbegin(), ending.rend(), value.rbegin());
    };

    myHexEdit.bytewindow = new ByteWindow(parent);
    if (!myHexEdit.bytewindow)
        throw std::runtime_error("UI - ByteWindow: not enough memory available");

    const auto& enableTableButtons = [](MainWindow *mainwindow, bool enable) {
        mainwindow->tableContextMenu.randomize.setEnabled(enable);
    };
    const auto& enableMenuButtons = [](MainWindow *mainwindow, bool enable) {
        if (enable) {
            mainwindow->updateMenuState();
        } else {
            mainwindow->ui->actionSave->setEnabled(false);
            mainwindow->ui->actionSave_Selection->setEnabled(false);
            mainwindow->ui->actionNDPId->setEnabled(false);
        }
    };
    const auto& enableHexEditButtons = [](MainWindow *mainwindow, bool enable) {
        mainwindow->myHexEdit.prependBytes.setEnabled(enable);
        mainwindow->myHexEdit.appendBytes.setEnabled(enable);
        mainwindow->myHexEdit.deleteBytes.setEnabled(enable);
        mainwindow->myHexEdit.deleteSelection.setEnabled(enable);
    };
    enableTableButtons(this, false);
    enableMenuButtons(this, false);
    enableHexEditButtons(this, false);

    tableContextMenu.randomize.setText("Randomize");
    tableContextMenu.menu.addAction(&tableContextMenu.randomize);

    myHexEdit.editor.setContextMenuPolicy(Qt::CustomContextMenu);
    myHexEdit.prependBytes.setText("Prepend byte(s)..");
    myHexEdit.appendBytes.setText("Append byte(s)..");
    myHexEdit.deleteBytes.setText("Delete byte(s)..");
    myHexEdit.deleteSelection.setText("Delete Selection");
    myHexEdit.contextMenu.addAction(&myHexEdit.prependBytes);
    myHexEdit.contextMenu.addAction(&myHexEdit.appendBytes);
    myHexEdit.contextMenu.addAction(&myHexEdit.deleteBytes);
    myHexEdit.contextMenu.addAction(&myHexEdit.deleteSelection);

    connect(&tableContextMenu.randomize, &QAction::triggered, this, [this](bool checked __attribute__((unused))){
        if (!ppp || isProcessing || isAnalyzing)
            return;

        ui->tableWidget->randomizeLayerItem(ppp);
        setEditorData(rawPacketAt(ui->tableWidget->currentRow()));
    });

    connect(ui->tableWidget, &QTableWidget::itemChanged, this, [this](QTableWidgetItem *item) {
        if (!item || !ppp || isProcessing || isAnalyzing)
            return;

        ui->tableWidget->setLayerItem(item, ppp, isProcessing);

        if (!isProcessing)
            setEditorData(rawPacketAt(item->row()));
    });

    connect(ui->tableWidget, &QTableWidget::customContextMenuRequested, this, [this, enableTableButtons](const QPoint& pos){
        const auto & globalPos = ui->tableWidget->viewport()->mapToGlobal(pos);
        const auto & col = ui->tableWidget->currentColumn() + 1;
        const auto & table = ui->tableWidget;

        const bool busy = isProcessing || isAnalyzing;
        if (!busy && ppp
            && (table->isEthernetSrcColumn(col) || table->isEthernetDstColumn(col)
                || table->isIpSrcColumn(col) || table->isIpDstColumn(col)
                || table->isPortSrcColumn(col) || table->isPortDstColumn(col)))
            enableTableButtons(this, true);
        else
            enableTableButtons(this, false);

        tableContextMenu.menu.popup(globalPos);
    });

    connect(myHexEdit.bytewindow, &QDialog::finished, this, [this](int result) {
        if (result == 0 || isProcessing || isAnalyzing)
            return;

        const auto option = myHexEdit.bytewindow->getOption();
        const int offset = myHexEdit.bytewindow->getOffset();
        const int size = myHexEdit.bytewindow->getSize();
        auto *rawPacket = currentSelectedPacket();
        if (!rawPacket || offset < 0 || size <= 0)
            return;

        const int len = static_cast<int>(rawPacket->getRawDataLen());
        switch (option) {
        case ByteWindowOption::BWO_UNKNOWN:
            return;
        case ByteWindowOption::BWO_INSERT: {
            if (offset > len)
                return;
            const std::vector<uint8_t> newBytes(static_cast<size_t>(size), 0);
            if (!rawPacket->reallocateData(static_cast<size_t>(len + size)))
                return;
            rawPacket->insertData(offset, newBytes.data(), newBytes.size());
            break;
        }
        case ByteWindowOption::BWO_DELETE:
            if (offset + size > len || !rawPacket->removeData(offset, size))
                return;
            break;
        }

        setEditorData(rawPacket);
        myHexEdit.editor.setCursorPosition(offset * 2);
    });

    connect(&myHexEdit.editor, &QAbstractScrollArea::customContextMenuRequested, this, [this](const QPoint& pos){
        const bool busy = isProcessing || isAnalyzing;
        const bool hasSelection = !ui->tableWidget->selectedItems().isEmpty();
        myHexEdit.prependBytes.setEnabled(!busy && hasSelection);
        myHexEdit.appendBytes.setEnabled(!busy && hasSelection);
        myHexEdit.deleteBytes.setEnabled(!busy && hasSelection);
        myHexEdit.deleteSelection.setEnabled(!busy && myHexEdit.editor.selectedData().size() != 0);

        auto globalPos = myHexEdit.editor.mapToGlobal(pos);
        auto selectedItem = myHexEdit.contextMenu.exec(globalPos);
        const auto cursorPos = myHexEdit.editor.cursorPosition() / 2;
        const auto selectionBegin = myHexEdit.editor.getSelectionBegin();
        const auto selectedLength = myHexEdit.editor.getSelectionEnd() - selectionBegin;
        const auto showByteWindow = [this, selectedLength](const ByteWindowOption& opt, int offset) {
            myHexEdit.bytewindow->set(opt, offset, selectedLength > 0 ? selectedLength : 1);
            myHexEdit.bytewindow->show();
        };

        if (selectedItem == &myHexEdit.prependBytes) {
            showByteWindow(ByteWindowOption::BWO_INSERT, cursorPos);
        } else if (selectedItem == &myHexEdit.appendBytes) {
            showByteWindow(ByteWindowOption::BWO_INSERT, cursorPos + 1);
        } else if (selectedItem == &myHexEdit.deleteBytes) {
            showByteWindow(ByteWindowOption::BWO_DELETE, cursorPos);
        } else if (selectedItem == &myHexEdit.deleteSelection) {
            auto *rawPacket = currentSelectedPacket();
            if (!rawPacket || selectedLength <= 0 || selectionBegin < 0)
                return;
            if (selectionBegin + selectedLength > static_cast<qint64>(rawPacket->getRawDataLen()))
                return;
            if (selectedLength == rawPacket->getRawDataLen())
                return;

            rawPacket->removeData(static_cast<int>(selectionBegin), static_cast<size_t>(selectedLength));
            setEditorData(rawPacket);
            myHexEdit.editor.setCursorPosition(selectionBegin * 2);
        }
    });

    connect(ui->actionOpen, &QAction::triggered, this, [this, enableTableButtons, enableMenuButtons, enableHexEditButtons](bool){
        if (isProcessing || isAnalyzing) {
            updateStatusBarMessage(tr("Loading in progress, please wait."));
            return;
        }

        QString fileName = QFileDialog::getOpenFileName(this, tr("Open PCAP File"), "", tr("PCAP Files (*.pcap);;All Files (*.*)"));
        if (fileName.isEmpty())
            return;

        ui->lineEdit->clear();
        enableTableButtons(this, false);
        enableMenuButtons(this, false);
        enableHexEditButtons(this, false);
        ui->actionSave_Selection->setEnabled(false);

        clearTableAsync([this, fileName, enableTableButtons, enableMenuButtons, enableHexEditButtons]() {
            PcapPlusPlus *old = ppp;
            ppp = nullptr;
            if (old)
                PcapPlusPlus::destroyAsync(old);
            try {
                ppp = new PcapPlusPlus(fileName.toStdString());
            } catch (const std::exception &e) {
                updateStatusBarMessage(tr("Could not open %1: %2").arg(fileName, QString::fromStdString(e.what())));
                return;
            }

            enableTableButtons(this, true);
            enableMenuButtons(this, true);
            enableHexEditButtons(this, false);
            ui->actionSave_Selection->setEnabled(false);
            emit processPcap();
        });
    });

    connect(ui->lineEdit, &QLineEdit::returnPressed, this, [this](){
        if (!ppp)
            return;

        if (isProcessing || isAnalyzing) {
            updateStatusBarMessage(tr("Loading in progress, please wait."));
            return;
        }

        const QString filter = ui->lineEdit->text();
        if (!ppp->setFilter(filter)) {
            ui->lineEdit->setStyleSheet("QLineEdit { background: rgb(255, 0, 0); }");
            return;
        }

        ui->lineEdit->setStyleSheet("QLineEdit { background: rgb(255, 255, 255); }");
        clearTableAsync([this, filter]() {
            ppp->closePcap();
            ppp->clearPackets();
            if (!ppp->openPcap() || !ppp->setFilter(filter)) {
                updateStatusBarMessage(tr("Reopen PCAP File to apply a BPF failed."));
                return;
            }

            emit processPcap();
        });
    });

    connect(ui->actionNDPId, &QAction::triggered, this, [this](bool){
        runNDPId();
    });

    connect(ui->actionSave, &QAction::triggered, this, [this, ends_with](bool){
        if (!ppp)
            return;

        QString selectedFilter;
        QFileDialog saveDialog;
        saveDialog.setDefaultSuffix("pcap");
        QString fileName = QFileDialog::getSaveFileName(this, tr("Save PCAP File"), "", tr("PCAP Files (*.pcap);;All Files (*.*)"), &selectedFilter);
        if (fileName.isEmpty())
            return;

        auto const suffix = "." + saveDialog.defaultSuffix();
        if (!ends_with(fileName, suffix))
            fileName += suffix;

        pcpp::PcapFileWriterDevice pcapWriter(fileName.toStdString(), ppp->getLinkLayer());
        if (!pcapWriter.open()) {
            updateStatusBarMessage(tr("Could not open file %1 for writing.").arg(fileName));
            return;
        }
        for (auto rawPacket = ppp->rawPacketsBegin(); rawPacket != ppp->rawPacketsEnd(); rawPacket++) {
            pcapWriter.writePacket(*rawPacket);
        }
        pcapWriter.flush();
        pcapWriter.close();
    });

    connect(ui->actionSave_Selection, &QAction::triggered, this, [this, ends_with](bool){
        if (!ppp)
            return;

        QString selectedFilter;
        QFileDialog saveDialog;
        saveDialog.setDefaultSuffix("pcap");
        QString fileName = saveDialog.getSaveFileName(this, tr("Save PCAP File"), "", tr("PCAP Files (*.pcap);;All Files (*.*)"), &selectedFilter);
        if (fileName.isEmpty())
            return;

        auto const suffix = "." + saveDialog.defaultSuffix();
        if (!ends_with(fileName, suffix))
            fileName += suffix;

        pcpp::PcapFileWriterDevice pcapWriter(fileName.toStdString(), ppp->getLinkLayer());
        if (!pcapWriter.open()) {
            updateStatusBarMessage(tr("Could not open file %1 for writing.").arg(fileName));
            return;
        }
        QItemSelectionModel *selectionModel = ui->tableWidget->selectionModel();
        QModelIndexList const & selectedRows = selectionModel->selectedRows();
        for (auto & selectedRow : selectedRows) {
            if (auto *rawPacket = rawPacketAt(selectedRow.row()))
                pcapWriter.writePacket(*rawPacket);
        }
        pcapWriter.flush();
        pcapWriter.close();
    });

    connect(this, &MainWindow::processPcap, this, [this](){
        startLoading();
    });

    connect(this, &MainWindow::onPacketAvailable, this, [this]() {
        if (ppp)
            emit ui->tableWidget->addRow(ppp);
    });

    connect(ui->tableWidget, &QTableWidget::currentCellChanged, this, [this](int currentRow, int, int, int) {
        if (currentRow >= 0)
            setEditorData(rawPacketAt(currentRow));
    });

    connect(ui->tableWidget, &QTableWidget::itemSelectionChanged, this, [this, enableHexEditButtons]() {
        enableHexEditButtons(this, ui->tableWidget->selectedItems().size() > 0);
        updateMenuState();
        if (ui->tableWidget->selectedItems().size() == 0 && myHexEdit.editor.data().size() > 0)
            myHexEdit.editor.setData(QByteArray());
    });

    connect(&myHexEdit.editor, &QHexEdit::dataChanged, this, [this] {
        if (isEditorUpdating || isProcessing || isAnalyzing)
            return;

        auto *rawPacket = currentSelectedPacket();
        if (!rawPacket)
            return;
        const QByteArray editorData = myHexEdit.editor.data();
        const int editorLen = editorData.size();
        const int rawLen = static_cast<int>(rawPacket->getRawDataLen());
        if (editorLen != rawLen) {
            if (editorLen > rawLen)
                rawPacket->reallocateData(static_cast<size_t>(editorLen));
            rawPacket->removeData(0, rawPacket->getRawDataLen());
            rawPacket->insertData(0, reinterpret_cast<const uint8_t *>(editorData.constData()), static_cast<size_t>(editorLen));
        }

        const int cursorPos = myHexEdit.editor.cursorPosition() / 2;
        if (cursorPos >= 0 && cursorPos < editorLen) {
            const QByteArray cursorData = editorData.mid(cursorPos, 1);
            rawPacket->removeData(cursorPos, 1);
            rawPacket->insertData(cursorPos, reinterpret_cast<const uint8_t *>(cursorData.constData()), 1);
        }
        const auto row = currentSelectedRow();
        if (row >= 0 && ppp)
            ppp->fixupHeaders(static_cast<size_t>(row));
    });
}

MainWindow::~MainWindow()
{
    qApp->removeEventFilter(this);
    // The loader reads the file and the analysis reads the packets; both must end before they are destroyed.
    loadStop = true;
    if (loadThread.joinable())
        loadThread.join();
    delete ndpidRunner;
    ndpidRunner = nullptr;
    ui->tableWidget->blockSignals(true);
    myHexEdit.editor.blockSignals(true);

    delete ui;
    ui = nullptr;

    delete myHexEdit.bytewindow;
    myHexEdit.bytewindow = nullptr;

    delete ppp;
    ppp = nullptr;
}

pcpp::RawPacket* MainWindow::currentSelectedPacket()
{
    const auto &selected = ui->tableWidget->selectedItems();
    if (selected.empty())
        return nullptr;

    return rawPacketAt(selected.last()->row());
}

pcpp::RawPacket* MainWindow::rawPacketAt(int row)
{
    if (!ppp || row < 0 || row >= ppp->rawPacketsEnd() - ppp->rawPacketsBegin())
        return nullptr;

    return &ppp->getRawPacket(static_cast<size_t>(row));
}

void MainWindow::setEditorData(const pcpp::RawPacket *rawPacket)
{
    isEditorUpdating = true;
    if (rawPacket)
        myHexEdit.editor.setData(QByteArray(reinterpret_cast<const char *>(rawPacket->getRawData()), rawPacket->getRawDataLen()));
    else
        myHexEdit.editor.setData(QByteArray());
    isEditorUpdating = false;
}

void MainWindow::clearTableAsync(std::function<void()> done)
{
    isReloading = true;
    updateMenuState();
    ui->tableWidget->clearSelection();
    setEditorData(nullptr);
    ui->tableWidget->setUpdatesEnabled(false);

    // Removing hundreds of thousands of rows at once blocks the GUI, so the rows are removed in slices.
    auto *timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, [this, timer, done]() {
        constexpr int ROWS_PER_SLICE = 2000;
        ui->tableWidget->setRowCount(std::max(0, ui->tableWidget->rowCount() - ROWS_PER_SLICE));
        if (ui->tableWidget->rowCount() > 0)
            return;

        timer->stop();
        timer->deleteLater();
        ui->tableWidget->setUpdatesEnabled(true);
        isReloading = false;
        updateMenuState();
        done();
    });
    timer->start(0);
}

void MainWindow::updateMenuState()
{
    const bool busy = isProcessing || isAnalyzing || isReloading;
    ui->actionOpen->setEnabled(!busy);
    ui->actionSave->setEnabled(ppp != nullptr && !isProcessing);
    ui->actionSave_Selection->setEnabled(ppp != nullptr && !isProcessing && !ui->tableWidget->selectedItems().isEmpty());
    ui->actionNDPId->setEnabled(ppp != nullptr && !busy);
    ui->lineEdit->setEnabled(!busy);
    myHexEdit.editor.setReadOnly(busy);
}

void MainWindow::startLoading()
{
    if (!ppp || isProcessing)
        return;

    isProcessing = true;
    loadStop = false;
    pendingBatches = 0;
    updateMenuState();
    loadStatusTimer.start();

    // Only this worker touches the file reader while loading. It sends packets to the GUI thread in batches,
    // so a filter that skips most of the file cannot block the event loop.
    PcapPlusPlus *loadedPpp = ppp;
    loadThread = std::thread([this, loadedPpp]() {
        constexpr size_t BATCH_SIZE = 256;
        constexpr int BATCH_INTERVAL_MS = 50;
        auto batch = std::make_shared<RawPacketList>();
        QElapsedTimer batchTimer;
        batchTimer.start();

        const auto send = [this, &batch, &batchTimer, loadedPpp]() {
            // Limit queued batches: the GUI thread drains the whole event queue in one go, so an unbounded
            // backlog would block timers and input for as long as it takes to process it.
            while (pendingBatches >= 4 && !loadStop)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            const qint64 position = loadedPpp->readStreamPosition();
            ++pendingBatches;
            QMetaObject::invokeMethod(this, [this, batch, position]() { consumeBatch(batch, position); }, Qt::QueuedConnection);
            batch = std::make_shared<RawPacketList>();
            batchTimer.restart();
        };

        while (!loadStop) {
            pcpp::RawPacket rawPacket;
            if (!loadedPpp->readRawPacket(rawPacket))
                break;
            batch->push_back(std::move(rawPacket));
            if (batch->size() >= BATCH_SIZE || batchTimer.elapsed() >= BATCH_INTERVAL_MS)
                send();
        }
        // Flush the rest, and also an empty batch so the progress reaches the GUI even without matching packets.
        send();
        QMetaObject::invokeMethod(this, [this]() { finishLoading(); }, Qt::QueuedConnection);
    });
}

void MainWindow::consumeBatch(std::shared_ptr<RawPacketList> batch, qint64 streamPosition)
{
    --pendingBatches;
    if (!ppp)
        return;

    ppp->setStreamPosition(streamPosition);
    for (auto &rawPacket : *batch) {
        pcpp::Packet packet;
        ppp->appendRawPacket(std::move(rawPacket), packet);
        emit onPacketAvailable();
    }

    if (loadStatusTimer.elapsed() >= 200) {
        updateStatusBarMessage(loadingProgressMessage(ppp));
        loadStatusTimer.restart();
    }
}

void MainWindow::finishLoading()
{
    if (loadThread.joinable())
        loadThread.join();

    ui->tableWidget->clearSelection();
    isProcessing = false;
    updateMenuState();

    pcpp::PcapFileReaderDevice::PcapStats stats;
    if (ppp && ppp->getPcapStatistics(stats))
        updateStatusBarMessage("PCAP loaded. Packets: " + QString::fromStdString(std::to_string(stats.packetsRecv))
                               + ", Dropped: " + QString::fromStdString(std::to_string(stats.packetsDrop)));
    else
        updateStatusBarMessage("No PCAP statistics available.");
}

void MainWindow::setAnalysisLocked(bool locked)
{
    isAnalyzing = locked;
    updateMenuState();
    if (locked) {
        savedEditTriggers = ui->tableWidget->editTriggers();
        ui->tableWidget->setEditTriggers(QAbstractItemView::NoEditTriggers);
    } else {
        ui->tableWidget->setEditTriggers(savedEditTriggers);
    }
}

void MainWindow::runNDPId()
{
    if (!ppp || isProcessing || isAnalyzing)
        return;

    // The packets stay unchanged until the analysis has finished (see setAnalysisLocked).
    auto *runner = new NDPIdRunner(this);
    ndpidRunner = runner;
    connect(runner, &NDPIdRunner::finished, this, [this, runner](const QByteArray &out, const QString &err) {
        ndpidRunner = nullptr;
        setAnalysisLocked(false);
        ui->actionNDPId->setEnabled(ppp != nullptr);
        runner->deleteLater();

        if (!err.isEmpty()) {
            updateStatusBarMessage(err);
            return;
        }

        updateStatusBarMessage(ndpidSummary(out));
        auto *viewer = new JsonViewer(this);
        viewer->setAttribute(Qt::WA_DeleteOnClose);
        viewer->setJsonLines(out);
        connect(viewer, &JsonViewer::packetSelected, this, [this](int row) {
            if (row < 0 || row >= ui->tableWidget->rowCount())
                return;
            ui->tableWidget->selectRow(row);
            ui->tableWidget->scrollToItem(ui->tableWidget->item(row, 0));
        });
        viewer->show();
    });

    setAnalysisLocked(true);
    ui->actionNDPId->setEnabled(false);
    updateStatusBarMessage(tr("nDPId: analysing %1 packets ..").arg(static_cast<qulonglong>(ppp->getRawPackets().size())));
    if (!runner->start(ppp->getRawPackets(), ppp->getLinkLayer())) {
        updateStatusBarMessage(runner->errorString());
        setAnalysisLocked(false);
        ui->actionNDPId->setEnabled(true);
        ndpidRunner = nullptr;
        delete runner;
    }
}

ssize_t MainWindow::currentSelectedRow()
{
    const auto &selected = ui->tableWidget->selectedItems();
    if (selected.empty())
        return -1;

    return selected.last()->row();
}

void MainWindow::closeEvent(QCloseEvent *closeEvent)
{
    isAboutToClose = true;
    loadStop = true;
    closeEvent->accept();
}

bool MainWindow::eventFilter(QObject *obj __attribute__((unused)), QEvent *event)
{
    if (event->type() == QEvent::MouseMove)
    {
        QMouseEvent const * const mouseEvent = static_cast<QMouseEvent*>(event);

        mouse.x = mouseEvent->pos().x();
        mouse.y = mouseEvent->pos().y();
        ui->statusbar->showMessage(tr("[x: %1 | y: %2] %3").arg(mouse.x, 4).arg(mouse.y, 4).arg(statusbarMessage));
    } else if (event->type() == QEvent::KeyPress) {
        QKeyEvent const * const key = static_cast<QKeyEvent*>(event);

        if (key->key() == Qt::Key_Backspace)
            keyboard.backspace = true;
    } else if (event->type() == QEvent::KeyRelease) {
        QKeyEvent const * const key = static_cast<QKeyEvent*>(event);

        if (key->key() == Qt::Key_Backspace)
            keyboard.backspace = false;
    }

    return false;
}

void MainWindow::updateStatusBarMessage(const QString & message) {
    statusbarMessage = message;
    ui->statusbar->showMessage(tr("[x: %1 | y: %2] %3").arg(mouse.x, 4).arg(mouse.y, 4).arg(message));
}

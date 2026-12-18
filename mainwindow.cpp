#include <qfiledialog.h>
#include <QDir>
#include <QMouseEvent>
#include <QTemporaryFile>
#include <vector>

#include "jsonviewer.h"
#include "mainwindow.h"
#include "ndpidrunner.h"
#include "ui_mainwindow.h"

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
        mainwindow->ui->actionSave->setEnabled(enable);
        mainwindow->ui->actionSave_Selection->setEnabled(enable);
        mainwindow->ui->actionNDPId->setEnabled(enable);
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
        if (!ppp)
            return;

        ui->tableWidget->randomizeLayerItem(ppp);
        setEditorData(rawPacketAt(ui->tableWidget->currentRow()));
    });

    connect(ui->tableWidget, &QTableWidget::itemChanged, this, [this](QTableWidgetItem *item) {
        if (!item || !ppp)
            return;

        ui->tableWidget->setLayerItem(item, ppp, isProcessing);

        if (!isProcessing)
            setEditorData(rawPacketAt(item->row()));
    });

    connect(ui->tableWidget, &QTableWidget::customContextMenuRequested, this, [this, enableTableButtons](const QPoint& pos){
        const auto & globalPos = ui->tableWidget->viewport()->mapToGlobal(pos);
        const auto & col = ui->tableWidget->currentColumn() + 1;
        const auto & table = ui->tableWidget;

        if (ppp
            && (table->isEthernetSrcColumn(col) || table->isEthernetDstColumn(col)
                || table->isIpSrcColumn(col) || table->isIpDstColumn(col)
                || table->isPortSrcColumn(col) || table->isPortDstColumn(col)))
            enableTableButtons(this, true);
        else
            enableTableButtons(this, false);

        tableContextMenu.menu.popup(globalPos);
    });

    connect(myHexEdit.bytewindow, &QDialog::finished, this, [this](int result) {
        if (result == 0)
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
        myHexEdit.deleteSelection.setEnabled(myHexEdit.editor.selectedData().size() != 0);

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
        if (isProcessing) {
            updateStatusBarMessage(tr("Loading in progress, please wait."));
            return;
        }

        QString fileName = QFileDialog::getOpenFileName(this, tr("Open PCAP File"), "", tr("PCAP Files (*.pcap);;All Files (*.*)"));
        if (fileName.isEmpty())
            return;

        ui->lineEdit->clear();
        clearTableAndEditor();
        enableTableButtons(this, false);
        enableMenuButtons(this, false);
        enableHexEditButtons(this, false);
        ui->actionSave_Selection->setEnabled(false);

        delete ppp;
        ppp = nullptr;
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

    connect(ui->lineEdit, &QLineEdit::returnPressed, this, [this](){
        if (!ppp)
            return;

        if (isProcessing) {
            updateStatusBarMessage(tr("Loading in progress, please wait."));
            return;
        }

        const QString filter = ui->lineEdit->text();
        if (!ppp->setFilter(filter)) {
            ui->lineEdit->setStyleSheet("QLineEdit { background: rgb(255, 0, 0); }");
            return;
        }

        ui->lineEdit->setStyleSheet("QLineEdit { background: rgb(255, 255, 255); }");
        clearTableAndEditor();
        ppp->closePcap();
        ppp->clearPackets();
        if (!ppp->openPcap() || !ppp->setFilter(filter)) {
            updateStatusBarMessage(tr("Reopen PCAP File to apply a BPF failed."));
            return;
        }

        emit processPcap();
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
        if (!ppp || isProcessing)
            return;

        pcpp::Packet packet;
        isProcessing = true;
        const QDateTime startTime = QDateTime::currentDateTime();
        while (ppp->processPacket(packet)) {
            if (isAboutToClose)
                break;

            emit onPacketAvailable();

            const QDateTime currentTime = QDateTime::currentDateTime();
            if (startTime.msecsTo(currentTime) % 100 == 0)
                qApp->processEvents();
        }
        ui->tableWidget->clearSelection();
        isProcessing = false;

        pcpp::PcapFileReaderDevice::PcapStats stats;
        if (ppp->getPcapStatistics(stats))
            updateStatusBarMessage("PCAP loaded. Packets: " + QString::fromStdString(std::to_string(stats.packetsRecv))
                                   + ", Dropped: " + QString::fromStdString(std::to_string(stats.packetsDrop)));
        else
            updateStatusBarMessage("No PCAP statistics available.");
    });

    connect(this, &MainWindow::onPacketAvailable, this, [this]() {
        if (ppp)
            emit ui->tableWidget->addRow(ppp);
    });

    connect(ui->tableWidget, &QTableWidget::currentCellChanged, this, [this](int currentRow, int, int, int) {
        if (!isProcessing && currentRow >= 0)
            setEditorData(rawPacketAt(currentRow));
    });

    connect(ui->tableWidget, &QTableWidget::itemSelectionChanged, this, [this, enableHexEditButtons]() {
        enableHexEditButtons(this, ui->tableWidget->selectedItems().size() > 0);
        ui->actionSave_Selection->setEnabled(ui->tableWidget->selectedItems().size() > 0);
        if (ui->tableWidget->selectedItems().size() == 0 && myHexEdit.editor.data().size() > 0)
            myHexEdit.editor.setData(QByteArray());
    });

    connect(&myHexEdit.editor, &QHexEdit::dataChanged, this, [this] {
        if (isEditorUpdating)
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

void MainWindow::clearTableAndEditor()
{
    ui->tableWidget->clearSelection();
    ui->tableWidget->clearContents();
    ui->tableWidget->setRowCount(0);
    setEditorData(nullptr);
}

void MainWindow::runNDPId()
{
    if (!ppp || isProcessing)
        return;

    // Analyze the current (possibly edited) packets, not the original file.
    auto *tmp = new QTemporaryFile(QDir::temp().filePath("pcap-editor-XXXXXX.pcap"), this);
    if (!tmp->open()) {
        updateStatusBarMessage(tr("Could not create temporary PCAP file."));
        delete tmp;
        return;
    }
    const QString tmpName = tmp->fileName();
    tmp->close();

    {
        pcpp::PcapFileWriterDevice pcapWriter(tmpName.toStdString(), ppp->getLinkLayer());
        if (!pcapWriter.open()) {
            updateStatusBarMessage(tr("Could not write temporary PCAP file."));
            delete tmp;
            return;
        }
        for (auto rawPacket = ppp->rawPacketsBegin(); rawPacket != ppp->rawPacketsEnd(); rawPacket++)
            pcapWriter.writePacket(*rawPacket);
        pcapWriter.flush();
        pcapWriter.close();
    }

    auto *runner = new NDPIdRunner(this);
    connect(runner, &NDPIdRunner::finished, this, [this, runner, tmp](const QByteArray &out, const QString &err) {
        ui->actionNDPId->setEnabled(ppp != nullptr);
        runner->deleteLater();
        tmp->deleteLater();

        if (!err.isEmpty()) {
            updateStatusBarMessage(err);
            return;
        }

        updateStatusBarMessage(tr("nDPId finished."));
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

    ui->actionNDPId->setEnabled(false);
    updateStatusBarMessage(tr("Running nDPId .."));
    if (!runner->start(tmpName)) {
        updateStatusBarMessage(runner->errorString());
        ui->actionNDPId->setEnabled(true);
        delete runner;
        delete tmp;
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

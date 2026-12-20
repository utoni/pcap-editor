#include "jsonviewer.h"

#include <QAction>
#include <QClipboard>
#include <QGuiApplication>
#include <QItemSelectionModel>
#include <QMenu>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QListView>
#include <QSplitter>
#include <QTreeWidget>
#include <QVBoxLayout>

JsonEventModel::JsonEventModel(QObject *parent)
    : QAbstractListModel(parent)
{
}

void JsonEventModel::setJsonLines(const QByteArray &data)
{
    beginResetModel();
    output = data;
    ranges.clear();

    int begin = 0;
    while (begin < output.size()) {
        int end = output.indexOf('\n', begin);
        if (end < 0)
            end = output.size();
        if (end > begin)
            ranges.append({begin, end - begin});
        begin = end + 1;
    }
    endResetModel();
}

QByteArray JsonEventModel::jsonAt(int row) const
{
    if (row < 0 || row >= ranges.size())
        return QByteArray();
    return output.mid(ranges[row].begin, ranges[row].length);
}

int JsonEventModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ranges.size();
}

QVariant JsonEventModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || role != Qt::DisplayRole)
        return QVariant();

    const int row = index.row();
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(jsonAt(row), &err);
    if (err.error != QJsonParseError::NoError)
        return tr("#%1 (JSON Parser Error): %2").arg(row + 1).arg(err.errorString());
    if (doc.isNull())
        return tr("#%1 (invalid JSON)").arg(row + 1);

    const QJsonObject obj = doc.object();
    QString title = tr("#%1").arg(row + 1);
    for (const char *key : {"flow_event_name", "packet_event_name", "daemon_event_name", "error_event_name"}) {
        if (obj.contains(key)) {
            title += " " + obj.value(key).toString();
            break;
        }
    }
    if (obj.contains("flow_id"))
        title += tr(" (flow %1)").arg(obj.value("flow_id").toVariant().toString());

    const QJsonValue packetId = obj.value("packet_id");
    if (packetId.isDouble() && packetId.toInt() > 0)
        title += tr(" [packet %1]").arg(packetId.toInt());
    return title;
}

namespace {

// Collects the key/value lines of an item; containers contribute their children.
void appendItem(QStringList &lines, const QTreeWidgetItem *item, bool withKeys)
{
    if (item->childCount() == 0) {
        lines << (withKeys ? QString("%1: %2").arg(item->text(0), item->text(1)) : item->text(1));
        return;
    }
    if (withKeys)
        lines << QString("%1:").arg(item->text(0));
    for (int i = 0; i < item->childCount(); ++i)
        appendItem(lines, item->child(i), withKeys);
}

} // namespace

JsonViewer::JsonViewer(QWidget *parent)
    : QDialog(parent)
    , model(new JsonEventModel(this))
    , list(new QListView(this))
    , tree(new QTreeWidget(this))
{
    setWindowTitle(tr("nDPId JSON output"));
    resize(1100, 600);

    list->setModel(model);
    list->setUniformItemSizes(true);

    tree->setColumnCount(2);
    tree->setHeaderLabels({tr("Key"), tr("Value")});
    tree->setAlternatingRowColors(true);
    tree->setSelectionMode(QAbstractItemView::ExtendedSelection);
    tree->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(tree, &QTreeWidget::customContextMenuRequested, this, [this](const QPoint &pos) {
        const QList<QTreeWidgetItem *> selected = tree->selectedItems();
        QMenu menu(this);
        QAction *copyPairs = menu.addAction(tr("Copy key and value"));
        QAction *copyValues = menu.addAction(tr("Copy value"));
        copyPairs->setEnabled(!selected.isEmpty());
        copyValues->setEnabled(!selected.isEmpty());

        QAction *chosen = menu.exec(tree->viewport()->mapToGlobal(pos));
        if (!chosen || selected.isEmpty())
            return;

        QStringList lines;
        for (const QTreeWidgetItem *item : selected)
            appendItem(lines, item, chosen == copyPairs);
        QGuiApplication::clipboard()->setText(lines.join('\n'));
    });

    auto *splitter = new QSplitter(this);
    splitter->addWidget(list);
    splitter->addWidget(tree);
    splitter->setStretchFactor(1, 2);

    auto *layout = new QVBoxLayout(this);
    layout->addWidget(splitter);

    connect(list->selectionModel(), &QItemSelectionModel::currentChanged, this,
            [this](const QModelIndex &current, const QModelIndex &) {
                if (current.isValid())
                    showEventDetails(current.row());
            });
}

void JsonViewer::addValue(QTreeWidgetItem *parent, const QString &key, const QJsonValue &value)
{
    auto *item = new QTreeWidgetItem(parent, {key});

    if (value.isObject()) {
        const QJsonObject obj = value.toObject();
        for (auto it = obj.begin(); it != obj.end(); ++it)
            addValue(item, it.key(), it.value());
    } else if (value.isArray()) {
        const QJsonArray arr = value.toArray();
        for (int i = 0; i < arr.size(); ++i)
            addValue(item, QString("[%1]").arg(i), arr.at(i));
    } else if (value.isNull()) {
        item->setText(1, "null");
    } else if (value.isBool()) {
        item->setText(1, value.toBool() ? "true" : "false");
    } else if (value.isDouble()) {
        item->setText(1, QString::number(value.toDouble(), 'f', value.toDouble() == qint64(value.toDouble()) ? 0 : -1));
    } else {
        item->setText(1, value.toString());
    }
}

void JsonViewer::setJsonLines(const QByteArray &output)
{
    tree->clear();
    model->setJsonLines(output);
    if (model->rowCount() > 0)
        list->setCurrentIndex(model->index(0, 0));
}

void JsonViewer::showEventDetails(int row)
{
    tree->clear();

    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(model->jsonAt(row), &err);
    if (doc.isNull()) {
        new QTreeWidgetItem(tree, {tr("Error"), err.errorString()});
        return;
    }

    const QJsonObject obj = doc.object();
    const QJsonValue packetId = obj.value("packet_id");
    if (packetId.isDouble() && packetId.toInt() > 0)
        emit packetSelected(packetId.toInt() - 1);

    auto *root = new QTreeWidgetItem(tree, {tr("Event %1").arg(row + 1)});
    for (auto it = obj.begin(); it != obj.end(); ++it)
        addValue(root, it.key(), it.value());
    root->setExpanded(true);
    tree->resizeColumnToContents(0);
}

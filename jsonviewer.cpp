#include "jsonviewer.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTreeWidget>
#include <QVBoxLayout>

JsonViewer::JsonViewer(QWidget *parent)
    : QDialog(parent)
    , tree(new QTreeWidget(this))
{
    setWindowTitle(tr("nDPId JSON output"));
    resize(900, 600);
    tree->setColumnCount(2);
    tree->setHeaderLabels({tr("Key"), tr("Value")});
    tree->setAlternatingRowColors(true);

    connect(tree, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem *current) {
        while (current && current->parent())
            current = current->parent();
        if (current && current->data(0, Qt::UserRole).isValid())
            emit packetSelected(current->data(0, Qt::UserRole).toInt());
    });
    connect(tree, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem *item) { populateChildren(item); });

    auto *layout = new QVBoxLayout(this);
    layout->addWidget(tree);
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

void JsonViewer::populateChildren(QTreeWidgetItem *item)
{
    const QVariant json = item->data(0, Qt::UserRole + 1);
    if (!json.isValid())
        return;
    // Build the subtree only once, when the event is expanded.
    item->setData(0, Qt::UserRole + 1, QVariant());
    delete item->takeChild(0);

    const QJsonObject obj = QJsonDocument::fromJson(json.toByteArray()).object();
    for (auto it = obj.begin(); it != obj.end(); ++it)
        addValue(item, it.key(), it.value());
}

void JsonViewer::setJsonLines(const QByteArray &output)
{
    tree->setUpdatesEnabled(false);
    tree->clear();

    int lineNo = 0;
    for (const QByteArray &rawLine : output.split('\n')) {
        // nDPId prefixes each JSON message with its length in digits.
        const int begin = rawLine.indexOf('{');
        if (begin < 0)
            continue;
        lineNo++;

        QJsonParseError err;
        const QByteArray json = rawLine.mid(begin);
        const QJsonDocument doc = QJsonDocument::fromJson(json, &err);
        if (doc.isNull()) {
            auto *item = new QTreeWidgetItem(tree, {tr("#%1 (invalid JSON)").arg(lineNo), err.errorString()});
            item->setToolTip(0, QString::fromUtf8(rawLine));
            continue;
        }

        const QJsonObject obj = doc.object();
        QString title = tr("#%1").arg(lineNo);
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

        auto *top = new QTreeWidgetItem(tree, {title});
        if (packetId.isDouble() && packetId.toInt() > 0)
            top->setData(0, Qt::UserRole, packetId.toInt() - 1);
        top->setData(0, Qt::UserRole + 1, json);
        new QTreeWidgetItem(top);
    }

    tree->setUpdatesEnabled(true);
    tree->resizeColumnToContents(0);
}

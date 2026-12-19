#ifndef JSONVIEWER_H
#define JSONVIEWER_H

#include <QDialog>
#include <QJsonValue>
#include <QString>

class QTreeWidget;
class QTreeWidgetItem;

// Shows newline-delimited JSON (e.g. nDPId events) as an expandable tree.
class JsonViewer : public QDialog
{
    Q_OBJECT

public:
    explicit JsonViewer(QWidget *parent = nullptr);
    void setJsonLines(const QByteArray &output);

signals:
    // 0-based packet index (nDPId packet_id is 1-based) of the selected event.
    void packetSelected(int row);

private:
    static void addValue(QTreeWidgetItem *parent, const QString &key, const QJsonValue &value);
    void populateChildren(QTreeWidgetItem *item);

    QTreeWidget *tree = nullptr;
};

#endif // JSONVIEWER_H

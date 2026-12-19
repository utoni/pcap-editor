#ifndef JSONVIEWER_H
#define JSONVIEWER_H

#include <QAbstractListModel>
#include <QByteArray>
#include <QDialog>
#include <QJsonValue>
#include <QString>
#include <QVector>

class QListView;
class QTreeWidget;
class QTreeWidgetItem;

// Newline-delimited JSON as a list model. Rows are parsed only when they are displayed.
class JsonEventModel : public QAbstractListModel
{
    Q_OBJECT

public:
    explicit JsonEventModel(QObject *parent = nullptr);
    void setJsonLines(const QByteArray &output);
    QByteArray jsonAt(int row) const;

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;

private:
    struct Range {
        int begin;
        int length;
    };

    QByteArray output;
    QVector<Range> ranges;
};

// Lists nDPId events and shows the JSON tree of the selected one.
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
    void showEventDetails(int row);

    JsonEventModel *model = nullptr;
    QListView *list = nullptr;
    QTreeWidget *tree = nullptr;
};

#endif // JSONVIEWER_H

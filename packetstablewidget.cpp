#include "packetstablewidget.h"

PacketsTableWidget::PacketsTableWidget(QWidget *parent) : QTableWidget(parent)
{
    connect(this, &PacketsTableWidget::addRow, this, [this](PcapPlusPlus *ppp) {
        addTableRow(ppp);
    });

    connect(this, &PacketsTableWidget::updateRow, this, [this](size_t index, PcapPlusPlus *ppp) {
        updateTableRow(index, ppp);
    });
}

void PacketsTableWidget::randomizeLayerItem(PcapPlusPlus *ppp)
{
    const auto y = currentRow();
    const auto col = currentColumn() + 1;

    if (!ppp || y < 0 || static_cast<size_t>(y) >= static_cast<size_t>(rowCount()))
        return;

    if (isEthernetSrcColumn(col) || isEthernetDstColumn(col)) {
        ppp->randomizeEth(y, isEthernetSrcColumn(col));
    } else if (isIpSrcColumn(col) || isIpDstColumn(col)) {
        ppp->randomizeIp(y, isIpSrcColumn(col));
    } else if (isPortSrcColumn(col) || isPortDstColumn(col)) {
        ppp->randomizePort(y, isPortSrcColumn(col));
    } else {
        return;
    }

    emit updateRow(y, ppp);
}

void PacketsTableWidget::setLayerItem(QTableWidgetItem *item, PcapPlusPlus *ppp, bool isProcessing)
{
    if (!item || !ppp || isProcessing)
        return;

    const auto y = item->row();
    const auto col = item->column() + 1;
    const auto text = item->text().toStdString();

    if (isEthernetSrcColumn(col) || isEthernetDstColumn(col)) {
        ppp->setEth(y, text, isEthernetSrcColumn(col));
    } else if (isIpSrcColumn(col) || isIpDstColumn(col)) {
        ppp->setIp(y, text, isIpSrcColumn(col));
    } else if (isPortSrcColumn(col) || isPortDstColumn(col)) {
        ppp->setPort(y, text, isPortSrcColumn(col));
    } else {
        return;
    }

    emit updateRow(y, ppp);
}


bool PacketsTableWidget::addTableRow(PcapPlusPlus *ppp)
{
    QTableWidgetItem* itemPacketId = new QTableWidgetItem();
    QTableWidgetItem* itemRelativeTime = new QTableWidgetItem();
    QTableWidgetItem* itemFrameLength = new QTableWidgetItem();
    QTableWidgetItem* itemFirstLayerProtocol = new QTableWidgetItem();
    QTableWidgetItem* itemSecondLayerProtocol = new QTableWidgetItem();
    QTableWidgetItem* itemThirdLayerProtocol = new QTableWidgetItem();
    QTableWidgetItem* itemSrcMac = new QTableWidgetItem();
    QTableWidgetItem* itemDstMac = new QTableWidgetItem();
    QTableWidgetItem* itemSrcIp = new QTableWidgetItem();
    QTableWidgetItem* itemDstIp = new QTableWidgetItem();
    QTableWidgetItem* itemSrcPort = new QTableWidgetItem();
    QTableWidgetItem* itemDstPort = new QTableWidgetItem();
    QTableWidgetItem* itemDesc = new QTableWidgetItem();

    if (!itemPacketId || !itemRelativeTime || !itemFrameLength || !itemFirstLayerProtocol || !itemSecondLayerProtocol || !itemThirdLayerProtocol
        || !itemSrcMac || !itemDstMac || !itemSrcIp || !itemDstIp || !itemSrcPort || ! itemDstPort || !itemDesc)
    {
        delete itemPacketId;
        delete itemRelativeTime;
        delete itemFrameLength;
        delete itemFirstLayerProtocol;
        delete itemSecondLayerProtocol;
        delete itemThirdLayerProtocol;
        delete itemSrcMac;
        delete itemDstMac;
        delete itemSrcIp;
        delete itemDstIp;
        delete itemSrcPort;
        delete itemDstPort;
        delete itemDesc;

        return false;
    }

    insertRow(rowCount());
    // nDPId numbers packets from 1 in file order; rows are only appended, so the row number is the packet_id.
    itemPacketId->setText(QString::number(rowCount()));
    setItem(rowCount() - 1, 0, itemPacketId);
    setItem(rowCount() - 1, 1, itemRelativeTime);
    setItem(rowCount() - 1, 2, itemFrameLength);
    setItem(rowCount() - 1, 3, itemFirstLayerProtocol);
    setItem(rowCount() - 1, 4, itemSecondLayerProtocol);
    setItem(rowCount() - 1, 5, itemThirdLayerProtocol);
    setItem(rowCount() - 1, 6, itemSrcMac);
    setItem(rowCount() - 1, 7, itemDstMac);
    setItem(rowCount() - 1, 8, itemSrcIp);
    setItem(rowCount() - 1, 9, itemDstIp);
    setItem(rowCount() - 1, 10, itemSrcPort);
    setItem(rowCount() - 1, 11, itemDstPort);
    setItem(rowCount() - 1, 12, itemDesc);

    item(rowCount() - 1, 0)->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemNeverHasChildren);
    item(rowCount() - 1, 1)->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemNeverHasChildren);
    item(rowCount() - 1, 2)->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemNeverHasChildren);
    item(rowCount() - 1, 3)->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemNeverHasChildren);
    item(rowCount() - 1, 4)->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemNeverHasChildren);
    item(rowCount() - 1, 5)->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemNeverHasChildren);
    item(rowCount() - 1, 12)->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemNeverHasChildren);

    emit updateRow(rowCount() - 1, ppp);
    return true;
}

bool PacketsTableWidget::updateTableRow(size_t index, PcapPlusPlus *ppp)
{
    if (!ppp || index >= static_cast<size_t>(rowCount()))
        return false;

    auto parsedPacket = pcpp::Packet(&ppp->getRawPacket(index));
    const auto *firstLayer = PcapPlusPlus::getFirstLayer(parsedPacket);
    const auto *secondLayer = firstLayer ? firstLayer->getNextLayer() : nullptr;
    const auto *thirdLayer = secondLayer ? secondLayer->getNextLayer() : nullptr;
    const auto ethTuple = PcapPlusPlus::getEthTuple(parsedPacket);
    const auto ipTuple = PcapPlusPlus::getIpTuple(parsedPacket);
    const auto l4Tuple = PcapPlusPlus::getLayer4Tuple(parsedPacket);

    if (!firstLayer)
        return false;

    item(index, 1)->setText(tr("%1").arg(parsedPacket.getRawPacket()->getPacketTimeStamp().tv_sec - static_cast<unsigned long long int>(ppp->getFirstPacketTimestamp())));
    item(index, 2)->setText(tr("%1").arg(parsedPacket.getRawPacket()->getFrameLength()));
    item(index, 3)->setText(tr("%1").arg(firstLayer ? PcapPlusPlus::getProtocolTypeAsString(firstLayer->getProtocol()) : ""));
    item(index, 4)->setText(tr("%1").arg(secondLayer ? PcapPlusPlus::getProtocolTypeAsString(secondLayer->getProtocol()) : ""));
    item(index, 5)->setText(tr("%1").arg(thirdLayer ? PcapPlusPlus::getProtocolTypeAsString(thirdLayer->getProtocol()) : ""));
    item(index, 6)->setText(tr("%1").arg(std::get<0>(ethTuple)));
    item(index, 7)->setText(tr("%1").arg(std::get<1>(ethTuple)));
    item(index, 8)->setText(tr("%1").arg(std::get<0>(ipTuple)));
    item(index, 9)->setText(tr("%1").arg(std::get<1>(ipTuple)));
    item(index, 10)->setText(tr("%1").arg(std::get<0>(l4Tuple)));
    item(index, 11)->setText(tr("%1").arg(std::get<1>(l4Tuple)));
    item(index, 12)->setText(tr("%1").arg(QString::fromStdString(thirdLayer ? thirdLayer->toString() : (secondLayer ? secondLayer->toString() : (firstLayer ? firstLayer->toString() : "")))));

    return true;
}

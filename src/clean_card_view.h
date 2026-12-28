/** @file
 *
 * Clean View: a plain-language "story + key facts" card for the selected
 * packet, shown in the packet details pane. The data comes from the
 * clean_view.lua post-dissector (hidden field "cleanview.card", JSON).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef CLEAN_CARD_VIEW_H
#define CLEAN_CARD_VIEW_H

#include <config.h>

#include <epan/proto.h>

#include <QScrollArea>
#include <QJsonObject>
#include <QString>

class QVBoxLayout;
class QWidget;

class CleanCardView : public QScrollArea
{
    Q_OBJECT
public:
    explicit CleanCardView(QWidget *parent = nullptr);

    /** Tell the Lua plugin which addresses belong to this PC, its router
     *  and its DNS servers (environment variable CLEANVIEW_ME). */
    static void publishNetworkInfo();

public slots:
    void setRootNode(proto_node *root_node);

signals:
    void filterRequested(const QString &filter);
    void showFullDetails();

private:
    QWidget *content_;
    QVBoxLayout *layout_;

    void resetContent();
    void showMessage(const QString &title, const QString &text);
    void render(const QJsonObject &card);
};

#endif // CLEAN_CARD_VIEW_H

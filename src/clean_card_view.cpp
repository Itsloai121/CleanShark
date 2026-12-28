/* clean_card_view.cpp
 *
 * Clean View: a plain-language "story + key facts" card for the selected
 * packet. See clean_card_view.h.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdlib.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

#include "clean_card_view.h"
#include "clean_net_info.h"

#include <epan/proto.h>
#include <epan/ftypes/ftypes.h>

#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QMap>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QPushButton>
#include <QRegularExpression>
#include <QStringList>
#include <QVBoxLayout>

namespace {

// ---------------------------------------------------------------- palette
// Dark purple theme
const QColor kBase("#1a1130");
const QColor kCritical("#ff8fa3");
const QColor kSerious("#ffb38a");

struct KindInfo {
    QString label;
    QColor color;
};

KindInfo kindInfo(const QString &kind)
{
    static const QMap<QString, KindInfo> kinds = {
        { "secure",    { QObject::tr("Encrypted"),       QColor("#6ea0ff") } },
        { "dns",       { QObject::tr("Name lookups"),    QColor("#ff8a5b") } },
        { "transport", { QObject::tr("Connections"),     QColor("#43c98a") } },
        { "network",   { QObject::tr("Network upkeep"),  QColor("#f0b13a") } },
        { "web",       { QObject::tr("Unencrypted web"), QColor("#f08bb8") } },
        { "other",     { QObject::tr("Other"),           QColor("#b4aacb") } },
    };
    return kinds.value(kind, kinds.value("other"));
}

QColor blend(const QColor &c, const QColor &base, qreal amount)
{
    return QColor::fromRgbF(c.redF() * amount + base.redF() * (1 - amount),
                            c.greenF() * amount + base.greenF() * (1 - amount),
                            c.blueF() * amount + base.blueF() * (1 - amount));
}

// Simple line icons drawn on a 24x24 grid.
void drawGlyph(QPainter &p, const QString &name)
{
    QPainterPath path;
    if (name == "secure") {
        path.addRoundedRect(QRectF(5, 11, 14, 9), 2, 2);
        path.moveTo(8, 11);
        path.lineTo(8, 8);
        path.arcTo(QRectF(8, 4, 8, 8), 180, -180);
        path.lineTo(16, 11);
    } else if (name == "dns") {
        path.addEllipse(QPointF(11, 11), 6.5, 6.5);
        path.moveTo(15.6, 15.6);
        path.lineTo(20, 20);
    } else if (name == "transport") {
        path.moveTo(4, 8);  path.lineTo(19, 8);
        path.moveTo(15.5, 4.5); path.lineTo(19, 8); path.lineTo(15.5, 11.5);
        path.moveTo(20, 16); path.lineTo(5, 16);
        path.moveTo(8.5, 12.5); path.lineTo(5, 16); path.lineTo(8.5, 19.5);
    } else if (name == "network") {
        path.arcMoveTo(QRectF(2, 8, 20, 20), 45);
        path.arcTo(QRectF(2, 8, 20, 20), 45, 90);
        path.arcMoveTo(QRectF(6.5, 12.5, 11, 11), 45);
        path.arcTo(QRectF(6.5, 12.5, 11, 11), 45, 90);
        p.drawPath(path);
        p.save();
        p.setBrush(p.pen().color());
        p.drawEllipse(QPointF(12, 18), 1.2, 1.2);
        p.restore();
        return;
    } else if (name == "web") {
        path.addEllipse(QPointF(12, 12), 9, 9);
        path.moveTo(3, 12); path.lineTo(21, 12);
        path.addEllipse(QPointF(12, 12), 3.8, 9);
    } else if (name == "shield") {
        path.moveTo(12, 3); path.lineTo(5, 6); path.lineTo(5, 11);
        path.cubicTo(5, 15.6, 8, 19.4, 12, 21);
        path.cubicTo(16, 19.4, 19, 15.6, 19, 11);
        path.lineTo(19, 6); path.closeSubpath();
    } else if (name == "warn") {
        path.moveTo(12, 4); path.lineTo(2.5, 20); path.lineTo(21.5, 20); path.closeSubpath();
        path.moveTo(12, 10); path.lineTo(12, 14);
        path.moveTo(12, 17.2); path.lineTo(12, 17.3);
    } else {
        p.save();
        p.setBrush(p.pen().color());
        for (qreal x : { 6.0, 12.0, 18.0 }) p.drawEllipse(QPointF(x, 12), 1.4, 1.4);
        p.restore();
        return;
    }
    p.drawPath(path);
}

QPixmap glyphPixmap(const QString &name, const QColor &color, int box, qreal dpr,
                    const QColor &background = QColor())
{
    QPixmap pm(QSize(box, box) * dpr);
    pm.setDevicePixelRatio(dpr);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    if (background.isValid()) {
        p.setPen(Qt::NoPen);
        p.setBrush(background);
        p.drawRoundedRect(QRectF(0, 0, box, box), box * 0.28, box * 0.28);
    }
    const qreal icon = background.isValid() ? box * 0.56 : box;
    p.translate((box - icon) / 2.0, (box - icon) / 2.0);
    p.scale(icon / 24.0, icon / 24.0);
    QPen pen(color, 2.1, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    drawGlyph(p, name);
    return pm;
}

QString esc(const QString &s) { return s.toHtmlEscaped(); }

QString fmtBytes(double n)
{
    if (n >= 1048576) return QString::number(n / 1048576, 'f', 1) + " MB";
    if (n >= 1024) return QString::number(n / 1024, 'f', 1) + " KB";
    return QString::number(qint64(n)) + " B";
}

QString fmtSeconds(double t)
{
    if (t < 60) return QString::number(t, 'f', 2) + " s";
    return QStringLiteral("%1 min %2 s").arg(int(t / 60)).arg(int(t) % 60);
}

QString serviceForPort(const QString &port)
{
    static const QMap<int, QString> svc = {
        { 53, "DNS" }, { 80, "web" }, { 443, "secure web" }, { 22, "SSH" }, { 25, "email" },
        { 123, "time" }, { 445, "file sharing" }, { 3389, "remote desktop" }, { 5353, "mDNS" },
        { 1900, "SSDP" }, { 67, "DHCP" }, { 68, "DHCP" }, { 993, "secure email" }, { 853, "secure DNS" },
    };
    return svc.value(port.toInt());
}

QMap<QString, QString> rowsOf(const QJsonArray &sections, const QString &prefix)
{
    QMap<QString, QString> out;
    for (const QJsonValue &sv : sections) {
        const QJsonObject s = sv.toObject();
        if (!s.value("title").toString().startsWith(prefix)) continue;
        for (const QJsonValue &rv : s.value("rows").toArray()) {
            const QJsonArray r = rv.toArray();
            if (r.size() == 2) out.insert(r.at(0).toString(), r.at(1).toString());
        }
    }
    return out;
}

QList<QPair<QString, QString>> orderedRowsOf(const QJsonArray &sections, const QString &prefix)
{
    QList<QPair<QString, QString>> out;
    for (const QJsonValue &sv : sections) {
        const QJsonObject s = sv.toObject();
        if (!s.value("title").toString().startsWith(prefix)) continue;
        for (const QJsonValue &rv : s.value("rows").toArray()) {
            const QJsonArray r = rv.toArray();
            if (r.size() == 2) out << qMakePair(r.at(0).toString(), r.at(1).toString());
        }
    }
    return out;
}

const char *kStyle =
    "#cvRoot { background: #1a1130; }"
    "QLabel { color: #eee8fa; background: transparent; }"
    "QLabel#cvChip { color: #c9bfe3; font-weight: 600; }"
    "QLabel#cvSub, QLabel#cvKey, QLabel#cvEmptyText { color: #a397c2; }"
    "QFrame#cvLine { background: #33284d; border: none; }"
    "QFrame#cvAlert { background: #3d1a30; border-radius: 10px; }"
    "QFrame#cvProb { background: #3d2a24; border-radius: 10px; }"
    "QLabel#cvAlertTitle { color: #ff8fa3; font-weight: 600; }"
    "QLabel#cvProbTitle { color: #ffb38a; font-weight: 600; }"
    "QPushButton#cvBtn { background: #2b1f47; color: #eee8fa; border: 1px solid #4a3a70;"
    "  border-radius: 8px; padding: 7px 14px; font-weight: 600; }"
    "QPushButton#cvBtn:hover { background: #362a57; }"
    "QPushButton#cvLink { background: transparent; color: #b9a4ff; border: none; padding: 7px 4px; }"
    "QPushButton#cvLink:hover { text-decoration: underline; }";

} // namespace

// ---------------------------------------------------------------- widget

CleanCardView::CleanCardView(QWidget *parent) :
    QScrollArea(parent),
    content_(nullptr),
    layout_(nullptr)
{
    setWidgetResizable(true);
    setFrameShape(QFrame::NoFrame);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setStyleSheet("QScrollArea { background: #1a1130; border: none; }");
    showMessage(tr("Clean View"), tr("Select a packet to see what happened."));
}

void CleanCardView::resetContent()
{
    QWidget *old = takeWidget();
    if (old) old->deleteLater();
    content_ = new QWidget();
    content_->setObjectName("cvRoot");
    content_->setAttribute(Qt::WA_StyledBackground, true);
    content_->setStyleSheet(kStyle);
    layout_ = new QVBoxLayout(content_);
    layout_->setContentsMargins(22, 18, 22, 22);
    layout_->setSpacing(12);
    setWidget(content_);
}

void CleanCardView::showMessage(const QString &title, const QString &text)
{
    resetContent();
    layout_->addStretch(1);
    QLabel *t = new QLabel(title);
    QFont f = t->font();
    f.setPointSizeF(f.pointSizeF() * 1.3);
    f.setWeight(QFont::DemiBold);
    t->setFont(f);
    t->setAlignment(Qt::AlignCenter);
    QLabel *m = new QLabel(text);
    m->setObjectName("cvEmptyText");
    m->setAlignment(Qt::AlignCenter);
    m->setWordWrap(true);
    layout_->addWidget(t);
    layout_->addWidget(m);
    layout_->addStretch(2);
}

void CleanCardView::setRootNode(proto_node *root_node)
{
    if (!root_node) {
        showMessage(tr("Clean View"), tr("Select a packet to see what happened."));
        return;
    }
    const int hf = proto_registrar_get_id_byname("cleanview.card");
    if (hf < 0) {
        showMessage(tr("Clean View plugin missing"),
                    tr("Put clean_view.lua in your personal Lua plugins folder "
                       "(Help → About Wireshark → Folders) and restart."));
        return;
    }

    QByteArray json;
    GPtrArray *found = proto_find_first_finfo(root_node, hf);
    if (found) {
        if (found->len > 0) {
            field_info *fi = static_cast<field_info *>(g_ptr_array_index(found, 0));
            if (fi && fi->value) {
                const char *s = fvalue_get_string(fi->value);
                if (s) json = QByteArray(s);
            }
        }
        g_ptr_array_free(found, true);
    }
    if (json.isEmpty()) {
        showMessage(tr("No summary"), tr("Clean View has no summary for this packet."));
        return;
    }
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &err);
    if (!doc.isObject()) {
        showMessage(tr("No summary"), tr("Clean View could not read this packet's summary."));
        return;
    }
    render(doc.object());
}

void CleanCardView::render(const QJsonObject &c)
{
    resetContent();
    const qreal dpr = devicePixelRatioF();
    const QString kind = c.value("kind").toString("other");
    const KindInfo ki = kindInfo(kind);
    const QJsonArray sections = c.value("sections").toArray();
    const QMap<QString, QString> overview = rowsOf(sections, "Overview");
    const QMap<QString, QString> who = rowsOf(sections, "Who is talking");

    // ------------------------------------------------ chip
    QHBoxLayout *chip = new QHBoxLayout();
    chip->setSpacing(8);
    QLabel *icon = new QLabel();
    icon->setPixmap(glyphPixmap(kind, ki.color, 28, dpr, blend(ki.color, kBase, 0.22)));
    QLabel *chipText = new QLabel(QStringLiteral("%1  ·  %2").arg(ki.label, c.value("proto").toString()));
    chipText->setObjectName("cvChip");
    chip->addWidget(icon);
    chip->addWidget(chipText);
    chip->addStretch(1);
    layout_->addLayout(chip);

    // ------------------------------------------------ headline
    QLabel *headline = new QLabel(c.value("what").toString());
    headline->setWordWrap(true);
    headline->setTextInteractionFlags(Qt::TextSelectableByMouse);
    QFont hf = headline->font();
    hf.setPointSizeF(hf.pointSizeF() * 1.55);
    hf.setWeight(QFont::DemiBold);
    headline->setFont(hf);
    layout_->addWidget(headline);

    // ------------------------------------------------ alert / problem boxes
    auto addBox = [&](const char *frameName, const char *titleName, const QString &glyph,
                      const QColor &color, const QString &title, const QJsonArray &items) {
        if (items.isEmpty()) return;
        QFrame *box = new QFrame();
        box->setObjectName(frameName);
        QHBoxLayout *hl = new QHBoxLayout(box);
        hl->setContentsMargins(14, 12, 14, 12);
        hl->setSpacing(10);
        QLabel *gl = new QLabel();
        gl->setPixmap(glyphPixmap(glyph, color, 18, dpr));
        hl->addWidget(gl, 0, Qt::AlignTop);
        QVBoxLayout *vl = new QVBoxLayout();
        vl->setSpacing(3);
        QLabel *tl = new QLabel(title);
        tl->setObjectName(titleName);
        vl->addWidget(tl);
        for (const QJsonValue &v : items) {
            QLabel *l = new QLabel(QStringLiteral("•  ") + v.toString());
            l->setWordWrap(true);
            l->setTextInteractionFlags(Qt::TextSelectableByMouse);
            vl->addWidget(l);
        }
        hl->addLayout(vl, 1);
        layout_->addWidget(box);
    };
    addBox("cvAlert", "cvAlertTitle", "shield", kCritical, tr("Security alert"), c.value("alerts").toArray());
    addBox("cvProb", "cvProbTitle", "warn", kSerious, tr("Something went wrong"), c.value("problems").toArray());

    // ------------------------------------------------ key facts
    QWidget *facts = new QWidget();
    QGridLayout *grid = new QGridLayout(facts);
    grid->setContentsMargins(0, 6, 0, 0);
    grid->setHorizontalSpacing(16);
    grid->setVerticalSpacing(0);
    grid->setColumnMinimumWidth(0, 104);
    grid->setColumnStretch(1, 1);
    int row = 0;
    auto hline = [&]() {
        QFrame *ln = new QFrame();
        ln->setObjectName("cvLine");
        ln->setFixedHeight(1);
        grid->addWidget(ln, row++, 0, 1, 2);
    };
    auto fact = [&](const QString &key, const QString &html) {
        if (html.trimmed().isEmpty()) return;
        QLabel *k = new QLabel(key);
        k->setObjectName("cvKey");
        k->setContentsMargins(0, 10, 0, 10);
        k->setAlignment(Qt::AlignLeft | Qt::AlignTop);
        QLabel *v = new QLabel(html);
        v->setTextFormat(Qt::RichText);
        v->setWordWrap(true);
        v->setTextInteractionFlags(Qt::TextSelectableByMouse);
        v->setContentsMargins(0, 10, 0, 10);
        grid->addWidget(k, row, 0, Qt::AlignTop);
        grid->addWidget(v, row, 1);
        row++;
        hline();
    };
    const QString sub = QStringLiteral("<br><span style=\"color:#a397c2;\">%1</span>");

    auto endpoint = [&](const QString &ip, const QString &port, const QString &name, const QString &where) {
        const bool local = where.contains("local");
        QString main = !name.isEmpty() ? name : (local ? tr("A device on your network") : ip);
        QStringList bits;
        if (main != ip && !ip.isEmpty() && ip != "?") bits << ip;
        if (!port.isEmpty()) {
            const QString s = serviceForPort(port);
            bits << (QStringLiteral("port ") + port + (s.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(s)));
        }
        if (!where.isEmpty() && name != QLatin1String("Your PC")) bits << where;
        return esc(main) + (bits.isEmpty() ? QString() : sub.arg(esc(bits.join(QStringLiteral(" · ")))));
    };

    hline();
    fact(tr("From"), endpoint(c.value("src").toString(), c.value("sport").toString(),
                              c.value("srcname").toString(), who.value("From is")));
    fact(tr("To"), endpoint(c.value("dst").toString(), c.value("dport").toString(),
                            c.value("dstname").toString(), who.value("To is")));
    if (!c.value("svc").toString().isEmpty()) fact(tr("Service"), esc(c.value("svc").toString()));

    static const QStringList technical = {
        "Handshake step", "Encryption", "Sender MAC", "Looking for", "Answered in",
        "Response time", "Server software", "Content type", "Browser/app"
    };
    for (const auto &kv : orderedRowsOf(sections, "Details")) {
        if (!technical.contains(kv.first)) fact(kv.first, esc(kv.second));
    }
    if (kind == "secure") {
        fact(tr("Encrypted"), QStringLiteral("<span style=\"color:#5be37a;font-weight:600;\">%1</span>").arg(tr("Yes"))
             + sub.arg(esc(tr("The contents are private - only the two ends can read them."))));
    } else if (kind == "web") {
        fact(tr("Encrypted"), QStringLiteral("<span style=\"color:#ff7a8a;font-weight:600;\">%1</span>").arg(tr("No"))
             + sub.arg(esc(tr("Anyone on the same network could read this."))));
    }
    fact(tr("Direction"), esc(overview.value("Direction")));
    fact(tr("Size"), esc(fmtBytes(c.value("len").toDouble())));
    const QRegularExpressionMatch clock = QRegularExpression("\\d{1,2}:\\d{2}:\\d{2}").match(overview.value("Captured at"));
    fact(tr("When"), esc((clock.hasMatch() ? clock.captured(0) + QStringLiteral(" · ") : QString())
                         + fmtSeconds(c.value("t").toDouble()) + tr(" into the capture")));
    layout_->addWidget(facts);

    // ------------------------------------------------ actions
    QHBoxLayout *actions = new QHBoxLayout();
    actions->setSpacing(8);
    const QString stream = c.value("stream").toString();
    if (!stream.isEmpty()) {
        const QStringList parts = stream.split(':');
        if (parts.size() == 2) {
            QPushButton *conv = new QPushButton(tr("Show the whole conversation"));
            conv->setObjectName("cvBtn");
            conv->setCursor(Qt::PointingHandCursor);
            const QString filter = QStringLiteral("%1.stream eq %2").arg(parts.at(0), parts.at(1));
            connect(conv, &QPushButton::clicked, this, [this, filter]() { emit filterRequested(filter); });
            actions->addWidget(conv);
        }
    }
    QPushButton *full = new QPushButton(tr("Full technical details"));
    full->setObjectName("cvLink");
    full->setCursor(Qt::PointingHandCursor);
    connect(full, &QPushButton::clicked, this, &CleanCardView::showFullDetails);
    actions->addWidget(full);
    actions->addStretch(1);
    layout_->addSpacing(4);
    layout_->addLayout(actions);
    layout_->addStretch(1);
}

// ---------------------------------------------------------------- network info

void CleanCardView::publishNetworkInfo()
{
#ifdef _WIN32
    QStringList ips, gateways, dns;
    ULONG size = 32 * 1024;
    QByteArray buf;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4 && rc == ERROR_BUFFER_OVERFLOW; attempt++) {
        buf.resize(int(size));
        rc = GetAdaptersAddresses(AF_UNSPEC,
                                  GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                  nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data()), &size);
    }
    if (rc != NO_ERROR) return;

    auto toString = [](const SOCKADDR *sa) -> QString {
        char out[INET6_ADDRSTRLEN] = { 0 };
        if (!sa) return QString();
        if (sa->sa_family == AF_INET) {
            inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in *>(sa)->sin_addr, out, sizeof out);
        } else if (sa->sa_family == AF_INET6) {
            inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6 *>(sa)->sin6_addr, out, sizeof out);
        }
        return QString::fromLatin1(out);
    };
    for (IP_ADAPTER_ADDRESSES *a = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto *u = a->FirstUnicastAddress; u; u = u->Next) ips << toString(u->Address.lpSockaddr);
        for (auto *g = a->FirstGatewayAddress; g; g = g->Next) gateways << toString(g->Address.lpSockaddr);
        for (auto *d = a->FirstDnsServerAddress; d; d = d->Next) dns << toString(d->Address.lpSockaddr);
    }
    ips.removeAll(QString());
    gateways.removeAll(QString());
    dns.removeAll(QString());
    ips.removeDuplicates();
    gateways.removeDuplicates();
    dns.removeDuplicates();
    const QString value = QStringLiteral("ips=%1;gw=%2;dns=%3")
                              .arg(ips.join(','), gateways.join(','), dns.join(','));
    _putenv_s("CLEANVIEW_ME", value.toLatin1().constData());
#elif defined(__linux__)
    // Set by hand to read a capture that was made on another computer.
    if (qEnvironmentVariableIsEmpty("CLEANVIEW_ME")) {
        qputenv("CLEANVIEW_ME", CleanNetInfo::describe().toLatin1());
    }
#endif
}

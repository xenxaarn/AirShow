// Robustness / correctness benchmark harness.
// Each scenario runs in its own process so a hang can be caught by the runner.
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QHostAddress>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QSettings>
#include <QSslSocket>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QXmlStreamReader>
#include <QtEndian>

#include <gst/gst.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <thread>

#include "protocol/AirShowHandler.h"
#include "protocol/MiracastHandler.h"
#include "cast/CastSession.h"
#include "cast/CastStreamingOffer.h"
#include "cast/CastStreamingReceiver.h"
#include "security/SecurityManager.h"
#include "settings/AppSettings.h"
#include "ui/ConnectionBridge.h"
#include "pipeline/MediaPipeline.h"
#include "web/WebInterface.h"

// Direct access to UpnpAdvertiser::writeRuntimeXml for the XML escaping check.
#include <string>
#include <upnp.h>
#define private public
#include "discovery/UpnpAdvertiser.h"
#undef private

namespace {

qint64 rssKb() {
    QFile f(QStringLiteral("/proc/self/status"));
    if (!f.open(QIODevice::ReadOnly)) return -1;
    const QByteArray data = f.readAll();
    const int idx = data.indexOf("VmRSS:");
    if (idx < 0) return -1;
    const int end = data.indexOf('\n', idx);
    const QByteArray line = data.mid(idx, end < 0 ? -1 : end - idx);
    const QList<QByteArray> parts = line.simplified().split(' ');
    if (parts.size() < 2) return -1;
    bool ok = false;
    const qint64 kb = parts[1].toLongLong(&ok);
    return ok ? kb : -1;
}

void pump(int ms) {
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

template <typename Pred>
bool spinUntil(Pred pred, int timeoutMs = 1500, int stepMs = 2) {
    QElapsedTimer t;
    t.start();
    while (!pred() && t.elapsed() < timeoutMs) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        std::this_thread::sleep_for(std::chrono::milliseconds(stepMs));
    }
    return pred();
}

void clearSettings() {
    QSettings s;
    s.remove("security");
    s.remove("receiver");
    s.remove("dlna");
    s.sync();
}

QJsonObject result(bool ok) {
    QJsonObject o;
    o[QStringLiteral("ok")] = ok;
    return o;
}

int finish(const QJsonObject& o) {
    QByteArray line = QJsonDocument(o).toJson(QJsonDocument::Compact);
    line.append('\n');
    fwrite(line.constData(), 1, size_t(line.size()), stdout);
    fflush(stdout);
    return o.value(QStringLiteral("ok")).toBool() ? 0 : 1;
}

// ── AirShow scenarios ────────────────────────────────────────────────────────

QByteArray helloLine() {
    QJsonObject hello;
    hello[QStringLiteral("type")] = QStringLiteral("HELLO");
    hello[QStringLiteral("version")] = 1;
    hello[QStringLiteral("deviceName")] = QStringLiteral("BenchmarkSender");
    hello[QStringLiteral("codec")] = QStringLiteral("h264");
    hello[QStringLiteral("maxResolution")] = QStringLiteral("1920x1080");
    hello[QStringLiteral("targetBitrate")] = 4000000;
    hello[QStringLiteral("fps")] = 30;
    QByteArray b = QJsonDocument(hello).toJson(QJsonDocument::Compact);
    b.append('\n');
    return b;
}

QByteArray airshowHandshakeHeader(const QByteArray& ack) {
    const int nl = ack.indexOf('\n');
    return nl >= 0 ? ack.left(nl) : ack;
}

QJsonObject benchAirShowBadFrameLen() {
    clearSettings();
    QJsonObject o = result(false);
    airshow::AirShowHandler handler(nullptr);
    if (!handler.start()) { o["error"] = "start failed"; return o; }

    QTcpSocket client;
    bool disconnected = false;
    QObject::connect(&client, &QTcpSocket::disconnected, [&] { disconnected = true; });
    client.connectToHost(QHostAddress::LocalHost, airshow::AirShowHandler::kAirShowPort);
    if (!spinUntil([&] { return client.state() == QAbstractSocket::ConnectedState; })) {
        o["error"] = "connect failed";
        handler.stop();
        return o;
    }
    QByteArray ack;
    client.write(helloLine());
    client.flush();
    spinUntil([&] {
        ack += client.readAll();
        return ack.contains('\n');
    });

    QByteArray hdr(airshow::AirShowHandler::kFrameHeaderSize, '\0');
    hdr[0] = char(airshow::AirShowHandler::kTypeVideoNal);
    const quint32 badLen = 0xFFFFFFF0u;
    const quint32 be = qToBigEndian(badLen);
    std::memcpy(hdr.data() + 2, &be, 4);

    QElapsedTimer timer;
    timer.start();
    client.write(hdr);
    client.flush();
    pump(500);  // before fix this never returns: readyRead loops forever
    const qint64 elapsed = timer.elapsed();

    o["ok"] = disconnected || client.state() == QAbstractSocket::UnconnectedState;
    o["disconnected"] = disconnected || client.state() == QAbstractSocket::UnconnectedState;
    o["elapsed_ms"] = elapsed;
    handler.stop();
    return o;
}

QJsonObject benchAirShowHandshakeOverflow() {
    clearSettings();
    QJsonObject o = result(false);
    airshow::AirShowHandler handler(nullptr);
    if (!handler.start()) { o["error"] = "start failed"; return o; }

    QTcpSocket client;
    bool disconnected = false;
    QObject::connect(&client, &QTcpSocket::disconnected, [&] { disconnected = true; });
    client.connectToHost(QHostAddress::LocalHost, airshow::AirShowHandler::kAirShowPort);
    if (!spinUntil([&] { return client.state() == QAbstractSocket::ConnectedState; })) {
        o["error"] = "connect failed";
        handler.stop();
        return o;
    }

    const qint64 rssBefore = rssKb();
    qint64 sent = 0;
    const QByteArray chunk(16 * 1024, 'A');
    const qint64 limit = 2 * 1024 * 1024;
    while (sent < limit && !disconnected && client.state() == QAbstractSocket::ConnectedState) {
        const qint64 n = client.write(chunk);
        if (n <= 0) break;
        client.flush();
        sent += n;
        pump(2);
    }
    const qint64 rssAfter = rssKb();
    o["sent_bytes"] = sent;
    o["disconnected"] = disconnected || client.state() == QAbstractSocket::UnconnectedState;
    o["rss_delta_kb"] = rssAfter >= 0 && rssBefore >= 0 ? rssAfter - rssBefore : -1;
    o["ok"] = o["disconnected"].toBool() && sent < limit;
    handler.stop();
    return o;
}

QJsonObject benchAirShowApproval() {
    clearSettings();
    QJsonObject o = result(false);
    airshow::AppSettings settings;
    settings.setRequireApproval(true);
    airshow::SecurityManager security(settings);
    security.setApprovalTimeoutMs(2000);

    QString requestId;
    int prompts = 0;
    QObject::connect(&security, &airshow::SecurityManager::requestApproval, &security,
                     [&](const QString& id, const QString&, const QString&) {
                         ++prompts;
                         requestId = id;
                     }, Qt::DirectConnection);

    airshow::AirShowHandler handler(nullptr);
    handler.setSecurityManager(&security);
    if (!handler.start()) { o["error"] = "start failed"; return o; }

    QTcpSocket client;
    client.connectToHost(QHostAddress::LocalHost, airshow::AirShowHandler::kAirShowPort);
    if (!spinUntil([&] { return client.state() == QAbstractSocket::ConnectedState; })) {
        o["error"] = "connect failed";
        handler.stop();
        return o;
    }
    QByteArray ack;
    bool ackBeforeResolve = false;
    client.write(helloLine());
    client.flush();
    for (int i = 0; i < 40; ++i) {
        pump(5);
        ack += client.readAll();
        if (ack.contains('\n')) { ackBeforeResolve = true; break; }
        if (prompts > 0) break;
    }
    const bool prompted = prompts > 0;
    if (!requestId.isEmpty()) security.resolveApproval(requestId, true);
    spinUntil([&] {
        ack += client.readAll();
        return ack.contains('\n');
    }, 1000);

    QJsonObject ackJson;
    const QByteArray line = airshowHandshakeHeader(ack);
    if (!line.isEmpty()) ackJson = QJsonDocument::fromJson(line).object();

    o["prompted"] = prompted;
    o["ack_before_resolve"] = ackBeforeResolve;
    o["ack_after_resolve"] = ackJson.value(QStringLiteral("type")).toString() ==
                             QStringLiteral("HELLO_ACK");
    o["ok"] = prompted && !ackBeforeResolve && o["ack_after_resolve"].toBool();
    client.disconnectFromHost();
    handler.stop();
    clearSettings();
    return o;
}

// ── Miracast scenarios ───────────────────────────────────────────────────────

QByteArray buildSourceReady(const QByteArray& name, uint16_t rtspPort) {
    QByteArray nameBytes = name;
    for (int i = 0; i + 1 < nameBytes.size(); i += 2) {
        char a = nameBytes[i];
        nameBytes[i] = nameBytes[i + 1];
        nameBytes[i + 1] = a;
    }
    QByteArray tlvs;
    auto appendTlv = [&](uint8_t type, const QByteArray& value) {
        tlvs.append(char(type)).append(char(value.size() >> 8)).append(char(value.size() & 0xff));
        tlvs.append(value);
    };
    appendTlv(0x00, nameBytes);
    appendTlv(0x02, QByteArray().append(char(rtspPort >> 8)).append(char(rtspPort & 0xff)));
    appendTlv(0x03, QByteArray(16, '\x42'));
    const int size = 4 + tlvs.size();
    return QByteArray().append(char(size >> 8)).append(char(size & 0xff))
                       .append(char(0x01)).append(char(0x01)) + tlvs;
}

struct MiracastFixture {
    QTcpServer rtspServer;
    airshow::MiracastHandler handler{nullptr};
    QTcpSocket mice;
    QTcpSocket* source = nullptr;

    bool start() {
        if (!rtspServer.listen(QHostAddress::LocalHost, 0)) return false;
        if (!handler.start()) return false;
        mice.connectToHost(QHostAddress::LocalHost, airshow::MiracastHandler::kMicePort);
        if (!spinUntil([&] { return mice.state() == QAbstractSocket::ConnectedState; }))
            return false;
        mice.write(buildSourceReady("BENCH-PC", rtspServer.serverPort()));
        mice.flush();
        if (!spinUntil([&] { return rtspServer.hasPendingConnections(); })) return false;
        source = rtspServer.nextPendingConnection();
        if (!source) return false;
        spinUntil([&] { return handler.state() == airshow::MiracastHandler::State::NegotiatingM1; });
        return true;
    }
    ~MiracastFixture() { handler.stop(); }
};

QJsonObject benchMiracastNegativeContentLength() {
    clearSettings();
    QJsonObject o = result(false);
    MiracastFixture f;
    if (!f.start()) { o["error"] = "fixture start failed"; return o; }

    QElapsedTimer timer;
    timer.start();
    f.source->write("X\r\nContent-Length: -100000\r\n\r\n");
    f.source->flush();
    pump(500);  // before fix: parseNextRtspMessage loops forever

    const bool sourceClosed =
        f.source->state() != QAbstractSocket::ConnectedState ||
        f.mice.state() != QAbstractSocket::ConnectedState;
    o["elapsed_ms"] = timer.elapsed();
    o["connection_closed"] = sourceClosed;
    o["state_waiting"] = f.handler.state() ==
                         airshow::MiracastHandler::State::WaitingSourceReady;
    o["ok"] = sourceClosed && o["state_waiting"].toBool();
    return o;
}

QJsonObject benchMiracastRtspOverflow() {
    clearSettings();
    QJsonObject o = result(false);
    MiracastFixture f;
    if (!f.start()) { o["error"] = "fixture start failed"; return o; }

    const qint64 rssBefore = rssKb();
    qint64 sent = 0;
    const QByteArray chunk(16 * 1024, 'X');
    const qint64 limit = 2 * 1024 * 1024;
    while (sent < limit && f.source->state() == QAbstractSocket::ConnectedState &&
           f.mice.state() == QAbstractSocket::ConnectedState) {
        const qint64 n = f.source->write(chunk);
        if (n <= 0) break;
        f.source->flush();
        sent += n;
        pump(2);
    }
    const qint64 rssAfter = rssKb();
    const bool closed = f.source->state() != QAbstractSocket::ConnectedState ||
                        f.mice.state() != QAbstractSocket::ConnectedState ||
                        f.handler.state() == airshow::MiracastHandler::State::WaitingSourceReady;
    o["sent_bytes"] = sent;
    o["closed"] = closed;
    o["rss_delta_kb"] = rssAfter >= 0 && rssBefore >= 0 ? rssAfter - rssBefore : -1;
    o["ok"] = closed && sent < limit;
    return o;
}

// ── Cast scenarios ───────────────────────────────────────────────────────────

QJsonObject benchCastSessionOversize() {
    clearSettings();
    QJsonObject o = result(false);
    QTcpServer server;
    if (!server.listen(QHostAddress::LocalHost, 0)) { o["error"] = "listen failed"; return o; }

    auto* clientSock = new QSslSocket;
    clientSock->connectToHost(QHostAddress::LocalHost, server.serverPort());
    if (!spinUntil([&] {
            return clientSock->state() == QAbstractSocket::ConnectedState &&
                   server.hasPendingConnections();
        })) {
        delete clientSock;
        o["error"] = "ssl socket plain connect failed";
        return o;
    }
    QTcpSocket* peer = server.nextPendingConnection();
    auto* session = new airshow::cast::CastSession(clientSock, nullptr, nullptr);

    const qint64 rssBefore = rssKb();
    const quint32 hugeBe = qToBigEndian<quint32>(0x7FFFFFFFu);
    peer->write(reinterpret_cast<const char*>(&hugeBe), 4);
    peer->flush();
    pump(20);

    qint64 sent = 0;
    const QByteArray zeros(64 * 1024, '\0');
    const qint64 limit = 8 * 1024 * 1024;
    while (sent < limit &&
           clientSock->state() == QAbstractSocket::ConnectedState &&
           peer->state() == QAbstractSocket::ConnectedState) {
        const qint64 n = peer->write(zeros);
        if (n <= 0) break;
        peer->flush();
        sent += n;
        pump(2);
    }
    pump(50);
    const qint64 rssAfter = rssKb();
    const bool closed = clientSock->state() != QAbstractSocket::ConnectedState ||
                        peer->state() != QAbstractSocket::ConnectedState;

    o["sent_bytes"] = sent;
    o["closed"] = closed;
    o["rss_delta_kb"] = rssAfter >= 0 && rssBefore >= 0 ? rssAfter - rssBefore : -1;
    o["ok"] = closed && sent < limit;

    delete session;
    pump(20);
    return o;
}

QByteArray castRtpProbe(uint32_t ssrc, uint16_t seq, uint8_t frameId,
                        uint16_t packetId, uint16_t maxPacketId) {
    QByteArray p(19, '\0');
    auto* d = reinterpret_cast<uint8_t*>(p.data());
    d[0] = 0x80;
    d[1] = 127;  // audio payload type
    d[2] = uint8_t(seq >> 8); d[3] = uint8_t(seq);
    d[4] = 0; d[5] = 0; d[6] = 0; d[7] = 1;
    d[8] = uint8_t(ssrc >> 24); d[9] = uint8_t(ssrc >> 16);
    d[10] = uint8_t(ssrc >> 8); d[11] = uint8_t(ssrc);
    d[12] = 0;  // no key / ref / ext
    d[13] = frameId;
    d[14] = uint8_t(packetId >> 8); d[15] = uint8_t(packetId);
    d[16] = uint8_t(maxPacketId >> 8); d[17] = uint8_t(maxPacketId);
    d[18] = 0x42;
    return p;
}

QJsonObject benchCastStreamingMaxPacketId() {
    clearSettings();
    QJsonObject o = result(false);
    airshow::cast::CastStream audio;
    audio.kind = airshow::cast::CastStream::Kind::Audio;
    audio.codec = "opus";
    audio.senderSsrc = 0x11223344;
    audio.rtpPayloadType = 127;
    audio.targetDelayMs = 500;

    airshow::cast::CastStreamingReceiver receiver;
    if (!receiver.start({audio})) { o["error"] = "receiver start failed"; return o; }

    QUdpSocket sender;
    if (!sender.bind(QHostAddress::LocalHost, 0)) {
        o["error"] = "sender bind failed";
        return o;
    }

    const qint64 rssBefore = rssKb();
    const uint16_t port = receiver.localPort();
    for (int frame = 0; frame < 20; ++frame) {
        const QByteArray pkt = castRtpProbe(audio.senderSsrc, uint16_t(frame),
                                           uint8_t(frame), 0, 0xFFFE);
        sender.writeDatagram(pkt, QHostAddress::LocalHost, port);
        sender.flush();
        pump(5);
    }
    pump(100);
    const qint64 rssAfter = rssKb();

    o["rss_delta_kb"] = rssAfter >= 0 && rssBefore >= 0 ? rssAfter - rssBefore : -1;
    o["delivered"] = qint64(receiver.framesDelivered(airshow::cast::CastStream::Kind::Audio));
    o["ok"] = o["rss_delta_kb"].toDouble() < 8192;  // < 8 MiB for 20 tiny packets
    return o;
}

// ── Security scenarios ───────────────────────────────────────────────────────

QJsonObject benchSecurityStaleApproval() {
    clearSettings();
    QJsonObject o = result(false);
    airshow::AppSettings settings;
    settings.setRequireApproval(true);
    airshow::SecurityManager manager(settings);
    manager.setApprovalTimeoutMs(100);

    QString requestId;
    int prompts = 0;
    QObject::connect(&manager, &airshow::SecurityManager::requestApproval, &manager,
                     [&](const QString& id, const QString&, const QString&) {
                         ++prompts;
                         requestId = id;
                     }, Qt::DirectConnection);

    std::atomic<bool> checkResult{true};
    std::thread worker([&] {
        checkResult = manager.checkConnection("StaleDevice", "Cast", "stale-id");
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(180));
    worker.join();
    pump(80);  // let the queued request registration run after timeout

    if (!requestId.isEmpty()) manager.resolveApproval(requestId, true);
    const bool trusted = settings.trustedDevices().contains("stale-id");

    o["check_result"] = checkResult.load();
    o["prompts_after_timeout"] = prompts;
    o["trusted_after_late_approval"] = trusted;
    o["ok"] = !checkResult.load() && !trusted && prompts == 0;
    clearSettings();
    return o;
}

QJsonObject benchSecurityAsyncTrust() {
    clearSettings();
    QJsonObject o = result(false);
    airshow::AppSettings settings;
    settings.setRequireApproval(true);
    airshow::SecurityManager manager(settings);
    manager.setApprovalTimeoutMs(60);

    QString requestId;
    QObject::connect(&manager, &airshow::SecurityManager::requestApproval, &manager,
                     [&](const QString& id, const QString&, const QString&) {
                         requestId = id;
                     }, Qt::DirectConnection);

    bool callbackValue = false;
    bool callbackCalled = false;
    manager.checkConnectionAsync("AsyncDevice", "Cast", "async-id",
                                 [&](bool approved) {
                                     callbackCalled = true;
                                     callbackValue = approved;
                                 });
    if (!requestId.isEmpty()) manager.resolveApproval(requestId, true);
    const bool trusted = settings.trustedDevices().contains("async-id");

    QElapsedTimer t;
    t.start();
    const bool fastPath = manager.checkConnection("AsyncDevice", "Cast", "async-id");
    const qint64 elapsed = t.elapsed();

    o["callback_called"] = callbackCalled;
    o["callback_value"] = callbackValue;
    o["trusted"] = trusted;
    o["second_connection_allowed"] = fastPath;
    o["second_check_ms"] = elapsed;
    o["ok"] = callbackCalled && callbackValue && trusted && fastPath && elapsed < 50;
    clearSettings();
    return o;
}

// ── Web / DLNA XML scenarios ─────────────────────────────────────────────────

QJsonObject benchWebFragmentedRequest() {
    QJsonObject o = result(false);
    QTcpServer probe;
    if (!probe.listen(QHostAddress::LocalHost, 0)) { o["error"] = "probe failed"; return o; }
    const uint16_t port = probe.serverPort();
    probe.close();

    airshow::WebInterface web(nullptr);
    if (!web.start(port)) { o["error"] = "web start failed"; return o; }

    QTcpSocket client;
    bool disconnected = false;
    QObject::connect(&client, &QTcpSocket::disconnected, [&] { disconnected = true; });
    client.connectToHost(QHostAddress::LocalHost, port);
    if (!spinUntil([&] { return client.state() == QAbstractSocket::ConnectedState; })) {
        o["error"] = "connect failed";
        web.stop();
        return o;
    }

    QByteArray response;
    client.write("GET /");
    client.flush();
    pump(100);
    response += client.readAll();
    const bool connectedAfterPartial = client.state() == QAbstractSocket::ConnectedState;
    const bool prematureResponse = !response.isEmpty();

    client.write(" HTTP/1.1\r\nHost: bench\r\n\r\n");
    client.flush();
    spinUntil([&] {
        response += client.readAll();
        return response.contains("\r\n\r\n");
    }, 1000);
    const QList<QByteArray> lines = response.split('\n');
    const QByteArray statusLine = lines.isEmpty() ? QByteArray() : lines[0].trimmed();
    const int status = statusLine.startsWith("HTTP/1.1 ") ?
        statusLine.mid(9, 3).toInt() : 0;

    o["connected_after_partial"] = connectedAfterPartial;
    o["premature_response"] = prematureResponse;
    o["status"] = status;
    o["ok"] = connectedAfterPartial && !prematureResponse && status == 200;
    client.disconnectFromHost();
    pump(10);
    (void)disconnected;
    web.stop();
    return o;
}

QJsonObject benchUpnpXmlEscaping() {
    QJsonObject o = result(false);
    const QString name = QStringLiteral("A&B <Living Room> \"TV\"");
    airshow::AppSettings settings;
    airshow::UpnpAdvertiser advertiser(
        &settings,
        std::string(AIRSHOW_SOURCE_DIR) + "/resources/dlna/MediaRenderer.xml");
    const std::string path = advertiser.writeRuntimeXml(
        name.toStdString(), "uuid:11111111-2222-3333-4444-555555555555");
    if (path.empty()) { o["error"] = "writeRuntimeXml failed"; return o; }

    QFile f(QString::fromStdString(path));
    if (!f.open(QIODevice::ReadOnly)) { o["error"] = "open failed"; return o; }
    const QByteArray xml = f.readAll();

    QXmlStreamReader reader(xml);
    QString friendlyName;
    bool sawFriendly = false;
    while (!reader.atEnd()) {
        reader.readNext();
        if (reader.isStartElement() && reader.name() == QStringLiteral("friendlyName")) {
            sawFriendly = true;
            friendlyName = reader.readElementText();
            break;
        }
    }
    const bool parseError = reader.hasError();

    o["xml_parse_error"] = parseError;
    o["error_string"] = reader.errorString();
    o["friendly_name"] = friendlyName;
    o["saw_friendly_name"] = sawFriendly;
    o["ok"] = !parseError && sawFriendly && friendlyName == name;
    return o;
}

}  // namespace

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("AirShowBench"));
    QCoreApplication::setApplicationName(QStringLiteral("AirShowBench"));
    gst_init(nullptr, nullptr);

    if (argc < 2) {
        fprintf(stderr, "usage: %s <scenario>\n", argv[0]);
        return 2;
    }
    const QString scenario = QString::fromLatin1(argv[1]);
    QJsonObject o;
    if      (scenario == "airshow_bad_frame_len")      o = benchAirShowBadFrameLen();
    else if (scenario == "airshow_handshake_overflow") o = benchAirShowHandshakeOverflow();
    else if (scenario == "airshow_approval")           o = benchAirShowApproval();
    else if (scenario == "miracast_negative_length")   o = benchMiracastNegativeContentLength();
    else if (scenario == "miracast_rtsp_overflow")     o = benchMiracastRtspOverflow();
    else if (scenario == "cast_session_oversize")      o = benchCastSessionOversize();
    else if (scenario == "cast_streaming_maxpacketid") o = benchCastStreamingMaxPacketId();
    else if (scenario == "security_stale_approval")    o = benchSecurityStaleApproval();
    else if (scenario == "security_async_trust")       o = benchSecurityAsyncTrust();
    else if (scenario == "web_fragmented_request")     o = benchWebFragmentedRequest();
    else if (scenario == "upnp_xml_escaping")          o = benchUpnpXmlEscaping();
    else {
        fprintf(stderr, "unknown scenario: %s\n", argv[1]);
        return 2;
    }
    o[QStringLiteral("scenario")] = scenario;
    return finish(o);
}

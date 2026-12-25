// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <QtCore/QBuffer>
#include <QtCore/QPointer>
#include <QtGui/QImageReader>
#include <QtGui/QMovie>
#include <QtGui/QPainter>
#include <QtQuick/QQuickImageProvider>
#include <memory>
#ifdef ZUPT_PDF
#include <QtPdf/QPdfDocument>
#endif

#ifdef ZUPT_VIDEO
#include <QtMultimedia/QMediaPlayer>
#include <QtMultimedia/QVideoFrame>
#include <QtMultimedia/QVideoSink>
#include <QtQuick/QQuickWindow>
#endif

// Owned by the QML engine. The synchronous provider is used only by local,
// uncached Image elements. The URL contains a numeric slot and a revision.
class VaultMedia final : public QQuickImageProvider {
    class Buffer final : public QBuffer {
    public:
        Buffer(const char *bytes, int length) {
            buffer().append(bytes, length);
            open(QIODevice::ReadOnly);
        }
        ~Buffer() override {
            close();
            const auto size = buffer().size();
            volatile char *p = buffer().data();
            for (qsizetype i = 0; i < size; ++i) p[i] = 0;
        }
    };

    QHash<int, QImage> thumbs;
    QImage image;
    std::unique_ptr<Buffer> source;
    std::unique_ptr<QMovie> movie;
    QString text;
#ifdef ZUPT_PDF
    std::unique_ptr<QPdfDocument> document;
#endif
#ifdef ZUPT_VIDEO
    QPointer<QMediaPlayer> player;
    std::unique_ptr<QVideoSink> softwareSink;
    QVideoFrame lastFrame;
    int frameNumber = -1;
#endif

public:
    VaultMedia() : QQuickImageProvider(QQuickImageProvider::Image) {}

    QImage requestImage(const QString &id, QSize *size, const QSize &) override {
        const auto key = id.section('/', 0, 0);
        const QImage result = key == QStringLiteral("view")
            ? (movie ? movie->currentImage() : image) : thumbs.value(key.toInt());
        if (size) *size = result.size();
        return result;
    }

    void clear(bool all) {
#ifdef ZUPT_PDF
        document.reset();
#endif
        text.fill(QChar(0));
        text.clear();
#ifdef ZUPT_VIDEO
        if (player) {
            player->stop();
            player->setSourceDevice(nullptr);
            if (softwareSink) player->setVideoSink(nullptr);
            player.clear();
        }
        softwareSink.reset();
        lastFrame = {};
        frameNumber = -1;
#endif
        movie.reset();
        source.reset();
        image = QImage();
        if (all) thumbs.clear();
    }

    int frame() {
#ifdef ZUPT_VIDEO
        // Qt Quick's software renderer cannot draw the VideoOutput texture.
        // Poll the latest frame only, without queuing decoded frames on the GUI.
        if (softwareSink) {
            const auto next = softwareSink->videoFrame();
            if (next.isValid() && !(next == lastFrame)) {
                lastFrame = next;
                image = next.toImage();
                if (!image.isNull()) ++frameNumber;
            }
            return frameNumber;
        }
#endif
        return movie ? movie->currentFrameNumber() : -1;
    }

    bool load(int index, bool thumbnail, const QByteArray &format, const char *bytes, int length) {
        if (!thumbnail) clear(false);
        auto data = std::make_unique<Buffer>(bytes, length);
        if (format == "text") {
            text = QString::fromUtf8(bytes, length);
            return true;
        }
        if (format == "pdf") {
#ifdef ZUPT_PDF
            source = std::move(data);
            document = std::make_unique<QPdfDocument>(nullptr);
            document->load(source.get());
            return document->status() == QPdfDocument::Status::Ready && page(0);
#else
            return false;
#endif
        }
        if (format == "video" || format == "audio") {
#ifdef ZUPT_VIDEO
            source = std::move(data);
            return true;
#else
            return false;
#endif
        }
        // Destroy the inspection reader before rewinding or dropping its device.
        if (!decode(index, thumbnail, format, data.get())) return false;
        if (thumbnail || !image.isNull()) return true;
        if (!data->seek(0)) return false;
        source = std::move(data);
        movie = std::make_unique<QMovie>(source.get(), format);
        movie->setCacheMode(QMovie::CacheNone);
        movie->start();
        if (!movie->currentImage().isNull()) return true;
        clear(false);
        return false;
    }

private:
    bool decode(int index, bool thumbnail, const QByteArray &format, QIODevice *data) {
        QImageReader reader(data, format);
        reader.setAutoDetectImageFormat(false);
        reader.setAutoTransform(true);
        const auto size = reader.size();
        if (size.isEmpty() || size.width() > 16384 || size.height() > 16384 ||
            qint64(size.width()) * size.height() > 32000000) return false;
        if (thumbnail) {
            if (thumbs.size() >= 12) return false;
            const auto box = size.scaled(360, 240, Qt::KeepAspectRatio);
            if (size.width() > box.width()) reader.setScaledSize(box);
            auto first = reader.read();
            if (first.isNull()) return false;
            thumbs.insert(index, first.scaled(360, 240, Qt::KeepAspectRatio, Qt::SmoothTransformation));
            return true;
        }
        if ((format == "gif" || format == "webp") && reader.supportsAnimation())
            return true;
        image = reader.read();
        return !image.isNull();
    }

public:
    QString plainText() const { return text; }

    int pageCount() const {
#ifdef ZUPT_PDF
        return document ? document->pageCount() : 0;
#else
        return 0;
#endif
    }

    bool page(int number) {
#ifdef ZUPT_PDF
        if (!document || number < 0 || number >= document->pageCount()) return false;
        const QSizeF points = document->pagePointSize(number);
        if (!points.isValid() || points.isEmpty()) return false;
        const QSize pixels = points.scaled(QSizeF(1600, 2000), Qt::KeepAspectRatio).toSize();
        const QImage page = document->render(number, pixels);
        if (page.isNull()) return false;
        // Pages are rendered with a transparent background; show them on
        // paper white, as a PDF reader does, instead of the dark vault.
        image = QImage(page.size(), QImage::Format_RGB32);
        image.fill(Qt::white);
        QPainter painter(&image);
        painter.drawImage(0, 0, page);
        painter.end();
        return true;
#else
        Q_UNUSED(number);
        return false;
#endif
    }

    bool attach(const QVariant &object) {
#ifdef ZUPT_VIDEO
        auto *target = qobject_cast<QMediaPlayer *>(object.value<QObject *>());
        if (!target || !source || movie || player) return false;
        player = target;
        if (QQuickWindow::graphicsApi() == QSGRendererInterface::Software ||
            QQuickWindow::sceneGraphBackend() == QStringLiteral("software") ||
            qgetenv("QT_QUICK_BACKEND") == "software") {
            softwareSink = std::make_unique<QVideoSink>();
            target->setVideoSink(softwareSink.get());
        }
        // Qt 6.4's GStreamer player ignores a device whose URL is empty. The
        // fixed name has no suffix, so other backends get no format hint.
        target->setSourceDevice(source.get(), QUrl(QStringLiteral("zupt-vault")));
        return true;
#else
        Q_UNUSED(object);
        return false;
#endif
    }
};

static VaultMedia *vaultMedia(QQmlApplicationEngine *engine) {
    return static_cast<VaultMedia *>(engine->imageProvider(QStringLiteral("vault")));
}

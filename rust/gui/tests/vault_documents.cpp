// SPDX-License-Identifier: AGPL-3.0-or-later
// Compile with Qt6Quick and Qt6Pdf, defining ZUPT_PDF.
#include <QtQml/QQmlApplicationEngine>
#include "../src/vault_media.h"
#include <QtGui/QGuiApplication>
#include <QtGui/QPainter>
#include <QtGui/QPdfWriter>
#include <cstdlib>
#include <iostream>

static void require(bool ok, const char *message) {
    if (!ok) {
        std::cerr << message << '\n';
        std::exit(1);
    }
}

int main(int argc, char **argv) {
    QGuiApplication app(argc, argv);
    VaultMedia media;
    const QByteArray text("<b>plain UTF-8</b>\n");
    require(media.load(0, false, "text", text.data(), text.size()), "text load");
    require(media.plainText() == QString::fromUtf8(text), "literal text");
    media.clear(true);
    require(media.plainText().isEmpty(), "clear text");
    require(!media.page(-1) && !media.page(0), "no document");

    QByteArray pdf;
    QBuffer output(&pdf);
    output.open(QIODevice::WriteOnly);
    {
        QPdfWriter writer(&output);
        QPainter painter(&writer);
        painter.fillRect(0, 0, 1000, 1000, Qt::red);
        require(writer.newPage(), "second fixture page");
        painter.fillRect(0, 0, 1000, 1000, Qt::blue);
    }
    output.close();
    require(media.load(0, false, "pdf", pdf.data(), pdf.size()), "PDF load");
    require(media.pageCount() == 2, "PDF page count");
    QSize size;
    const QImage first = media.requestImage("view/1", &size, {});
    require(!first.isNull() && size.width() <= 1600 && size.height() <= 2000,
            "bounded PDF rendering");
    require(media.page(1), "second page render");
    require(first != media.requestImage("view/2", &size, {}), "distinct pages");
    require(!media.page(-1) && !media.page(2), "PDF page bounds");
    media.clear(true);
    require(media.pageCount() == 0, "clear PDF");
    require(media.requestImage("view/3", &size, {}).isNull(), "clear rendered page");
    require(!media.load(0, false, "pdf", "invalid", 7), "invalid PDF rejected");
    std::cout << "document provider: passed\n";
}

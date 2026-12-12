/*
 * Kdbx4SelfTest.cpp
 *
 * Developer-only on-device probe for the read-only KDBX 4 engine.
 * Licensed under the MIT license.
 */

#include "Kdbx4SelfTest.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>

#include "db/v4/PwDatabaseV4.h"
#include "util/Util.h"

namespace {

const char* const SELFTEST_DB_PATH =
        "/accounts/1000/shared/documents/keepassb-selftest/test_db.kdbx";
const char* const SELFTEST_PASSWORD = "MyTestPass";
const char* const SELFTEST_TRIGGER = "shared/documents/keepassb-selftest.trigger";
const char* const SELFTEST_RESULT = "shared/documents/keepassb-selftest.log";

QString sandboxPath(const char* relativePath) {
    return QDir().absoluteFilePath(QString::fromUtf8(relativePath));
}

void writeResult(const QString& text) {
    QFile result(sandboxPath(SELFTEST_RESULT));
    if (result.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        result.write(text.toUtf8());
        result.close();
    }
}

} // namespace

void Kdbx4SelfTest::runIfRequested() {
    // One-shot developer probe: the trigger is removed before the slow part,
    // so a crash cannot cause an endless test loop on every application start.
    const QString trigger = sandboxPath(SELFTEST_TRIGGER);
    if (!QFile::exists(trigger)) {
        return;
    }
    QFile::remove(trigger);

    QFile dbFile(QString::fromUtf8(SELFTEST_DB_PATH));
    if (!dbFile.exists()) {
        const QString message = QString::fromUtf8("FAIL: no fixture at %1").arg(
                QString::fromUtf8(SELFTEST_DB_PATH));
        LOG("KDBX4 selftest: %s", qPrintable(message));
        writeResult(message + QLatin1Char('\n'));
        return;
    }
    if (!dbFile.open(QIODevice::ReadOnly)) {
        const QString message = QString::fromUtf8("FAIL: cannot read %1: %2")
                .arg(QString::fromUtf8(SELFTEST_DB_PATH), dbFile.errorString());
        LOG("KDBX4 selftest: %s", qPrintable(message));
        writeResult(message + QLatin1Char('\n'));
        return;
    }
    const QByteArray dbData = dbFile.readAll();
    dbFile.close();

    PwDatabaseV4 database;
    database.setDatabaseFilePath(QString::fromUtf8(SELFTEST_DB_PATH));

    QElapsedTimer timer;
    timer.start();
    database.load(dbData, QString::fromUtf8(SELFTEST_PASSWORD), QByteArray());
    const qint64 elapsed = timer.elapsed();

    PwGroup* root = database.getRootGroup();
    if (!root) {
        const QString message = QString::fromUtf8("FAIL: could not open %1 after %2 ms")
                .arg(QString::fromUtf8(SELFTEST_DB_PATH))
                .arg((qlonglong)elapsed);
        LOG("KDBX4 selftest: %s", qPrintable(message));
        writeResult(message + QLatin1Char('\n'));
        return;
    }

    QList<PwGroup*> groups;
    QList<PwEntry*> entries;
    root->getAllChildren(groups, entries);
    const QString message = QString::fromUtf8(
            "PASS: opened %1 in %2 ms; root=%3 groups=%4 entries=%5 readOnly=%6")
            .arg(QString::fromUtf8(SELFTEST_DB_PATH))
            .arg((qlonglong)elapsed)
            .arg(root->getName())
            .arg(groups.size())
            .arg(entries.size())
            .arg(database.isReadOnly() ? 1 : 0);
    LOG("KDBX4 selftest: %s", qPrintable(message));
    writeResult(message + QLatin1Char('\n'));
}

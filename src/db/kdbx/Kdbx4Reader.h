/*
 * Kdbx4Reader.h
 *
 * Read-only KDBX 4 loader built on the vendored FlipPass kdbx engine.
 * Licensed under the MIT license.
 */

#ifndef KDBX4READER_H_
#define KDBX4READER_H_

#include <QByteArray>
#include <QString>

class PwDatabaseV4;
class PwGroupV4;
class ProgressObserver;

struct Kdbx4ReadResult {
    enum Status {
        Success = 0,
        InvalidCredentials,
        FormatError,
        ResourceError
    };

    Status status;
    QString message;
    PwGroupV4* rootGroup; /* caller owns on Success */

    Kdbx4ReadResult() : status(FormatError), rootGroup(NULL) {}
};

/**
 * Opens a KDBX 4 database with the vendored read-only engine and maps its
 * groups and entries into the KeePassB V4 model.
 *
 * `compositeKey` is the 32-byte composite key produced by
 * PwDatabaseV4::buildCompositeKey(). `progress` may be NULL.
 *
 * Runs synchronously on the calling (UI) thread.
 */
class Kdbx4Reader {
public:
    static Kdbx4ReadResult read(const QString& filePath,
                                const QByteArray& compositeKey,
                                PwDatabaseV4* database,
                                ProgressObserver* progress);
};

#endif /* KDBX4READER_H_ */

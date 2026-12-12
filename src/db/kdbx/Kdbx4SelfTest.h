/*
 * Kdbx4SelfTest.h
 *
 * Developer-only on-device probe for the read-only KDBX 4 engine.
 * Licensed under the MIT license.
 */

#ifndef KDBX4SELFTEST_H_
#define KDBX4SELFTEST_H_

/**
 * If a KDBX 4 fixture is present in shared documents, opens it with the
 * well-known test password and logs the result. Does nothing otherwise.
 *
 * Compiled only into Debug builds.
 */
class Kdbx4SelfTest {
public:
    static void runIfRequested();
};

#endif /* KDBX4SELFTEST_H_ */

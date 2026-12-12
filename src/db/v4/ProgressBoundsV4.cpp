/*
 * ProgressBoundsV4.cpp
 *
 * Copyright (c) 2014-2016 Andrei Popleteev.
 * Licensed under the MIT license.
 */

#include "ProgressBoundsV4.h"

// DB unlock stages progress percentage
const quint8 UNLOCK_PROGRESS_KEY_TRANSFORM[]  = { 0, 60};
const quint8 UNLOCK_PROGRESS_DECRYPTION[]     = {60, 70};
const quint8 UNLOCK_PROGRESS_READ_BLOCKS[]    = {70, 75};
const quint8 UNLOCK_PROGRESS_GZIP_INFLATE[]   = {75, 80};
const quint8 UNLOCK_PROGRESS_XML_PARSING[]    = {80, 100};

// DB save stages progress percentage
const quint8 SAVE_PROGRESS_KEY_TRANSFORM[]  = { 0, 65};
const quint8 SAVE_PROGRESS_XML_WRITING[]    = {65, 80};
const quint8 SAVE_PROGRESS_GZIP_DEFLATE[]   = {80, 85};
const quint8 SAVE_PROGRESS_WRITE_BLOCKS[]   = {85, 90};
const quint8 SAVE_PROGRESS_ENCRYPTION[]     = {90, 100};

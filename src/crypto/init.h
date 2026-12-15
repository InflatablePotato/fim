/* SPDX-License-Identifier: Apache-2.0 */
#ifndef FIM_CRYPTO_INIT_H
#define FIM_CRYPTO_INIT_H

#include "core/status.h"

/*
 * Keeps OpenSSL from reading a configuration file, whose name can come from the environment or from
 * a directory that was chosen when OpenSSL was built. Such a file can load code into this process
 * or replace the algorithms. Call this before anything else that uses OpenSSL.
 */
fim_status fim_crypto_init(void);

#endif

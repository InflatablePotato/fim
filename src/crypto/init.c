/* SPDX-License-Identifier: Apache-2.0 */
#include "crypto/init.h"

#include <openssl/crypto.h>

fim_status fim_crypto_init(void) {
    return OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) == 1 ? FIM_OK : FIM_ERR_CRYPTO;
}

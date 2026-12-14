/* SPDX-License-Identifier: Apache-2.0 */
#include "baseline/signature.h"

#include <stdlib.h>
#include <string.h>

#include "baseline/json.h"
#include "crypto/base64.h"

#define SIGNATURE_FORMAT "fim-signature"
#define SIGNATURE_ALGORITHM "ed25519"

static fim_status parse_document(yyjson_val *root, fim_signature *signature,
                                 fim_baseline_error *error) {
    enum { FORMAT, VERSION, ALGORITHM, FINGERPRINT, SIGNATURE, N };
    static const char *const names[N] = {"format", "version", "algorithm", "key_fingerprint",
                                         "signature"};
    if (!yyjson_equals_str(yyjson_obj_get(root, "format"), SIGNATURE_FORMAT)) {
        return fim_json_invalid(error, "not a FIM signature");
    }
    /* Before the other fields, which another version can have changed. */
    yyjson_val *version = yyjson_obj_get(root, "version");
    if (!yyjson_is_uint(version) || yyjson_get_uint(version) != 1) {
        return fim_json_invalid(error, "unsupported format version");
    }
    yyjson_val *values[N];
    fim_status status = fim_json_members(root, names, N, values, error);
    if (status != FIM_OK) {
        return status;
    }
    if (!yyjson_equals_str(values[ALGORITHM], SIGNATURE_ALGORITHM)) {
        return fim_json_invalid(error, "unknown or missing \"algorithm\"");
    }
    const char *fingerprint = fim_json_text(values[FINGERPRINT]);
    if (fingerprint == NULL || !fim_digest_text_is_valid(FIM_ALG_SHA256, fingerprint)) {
        return fim_json_invalid(error, "invalid or missing \"key_fingerprint\"");
    }
    memcpy(signature->key_fingerprint, fingerprint, strlen(fingerprint) + 1);

    const char *text = fim_json_text(values[SIGNATURE]);
    unsigned char *raw = NULL;
    size_t size = 0;
    status = text == NULL ? FIM_ERR_USAGE : fim_base64_decode(text, &raw, &size);
    if (status == FIM_OK && size == FIM_SIGNATURE_SIZE) {
        memcpy(signature->signature, raw, FIM_SIGNATURE_SIZE);
    } else if (status != FIM_ERR_NO_MEMORY) {
        status = fim_json_invalid(error, "invalid or missing \"signature\"");
    }
    free(raw);
    return status;
}

fim_status fim_signature_parse(const char *data, size_t size, fim_signature *signature,
                               fim_baseline_error *error) {
    *signature = (fim_signature){0};
    *error = (fim_baseline_error){0};
    yyjson_doc *doc;
    fim_status status = fim_json_read(data, size, &doc, error);
    if (status != FIM_OK) {
        return status;
    }
    status = parse_document(yyjson_doc_get_root(doc), signature, error);
    yyjson_doc_free(doc);
    return status;
}

fim_status fim_signature_write(const fim_signature *signature, char **text, size_t *size) {
    *text = NULL;
    char *encoded;
    fim_status status = fim_base64_encode(signature->signature, FIM_SIGNATURE_SIZE, &encoded);
    if (status != FIM_OK) {
        return status;
    }
    fim_json_writer w = {.doc = yyjson_mut_doc_new(NULL)};
    if (w.doc == NULL) {
        free(encoded);
        return FIM_ERR_NO_MEMORY;
    }
    yyjson_mut_val *root = yyjson_mut_obj(w.doc);
    yyjson_mut_doc_set_root(w.doc, root);
    fim_json_check(&w, yyjson_mut_obj_add_str(w.doc, root, "format", SIGNATURE_FORMAT));
    fim_json_check(&w, yyjson_mut_obj_add_uint(w.doc, root, "version", 1));
    fim_json_check(&w, yyjson_mut_obj_add_str(w.doc, root, "algorithm", SIGNATURE_ALGORITHM));
    fim_json_check(
        &w, yyjson_mut_obj_add_str(w.doc, root, "key_fingerprint", signature->key_fingerprint));
    fim_json_check(&w, yyjson_mut_obj_add_str(w.doc, root, "signature", encoded));
    status = fim_json_finish(&w, FIM_OK, text, size);
    free(encoded);
    return status;
}

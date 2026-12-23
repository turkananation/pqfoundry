#include "pqfoundry.h"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(sizeof(pqfoundry_error_t) == 8, "pqfoundry_error_t must be 8 bytes");
_Static_assert(offsetof(pqfoundry_error_t, code) == 0, "error code must be first");
_Static_assert(offsetof(pqfoundry_error_t, detail) == 4, "error detail must be second");

_Static_assert(sizeof(pqfoundry_approval_t) == 116, "approval must be 116 bytes");
_Static_assert(offsetof(pqfoundry_approval_t, role) == 16, "role offset");
_Static_assert(offsetof(pqfoundry_approval_t, reserved) == 18, "approval reserved offset");
_Static_assert(offsetof(pqfoundry_approval_t, transcript_digest) == 20, "digest offset");
_Static_assert(offsetof(pqfoundry_approval_t, attestation) == 52, "attestation offset");

_Static_assert(sizeof(pqfoundry_quorum_policy_t) == 4, "quorum policy must be 4 bytes");
_Static_assert(sizeof(pqfoundry_ceremony_outcome_t) == 36, "outcome must be 36 bytes");
_Static_assert(offsetof(pqfoundry_ceremony_outcome_t, audit_digest) == 4, "audit digest offset");
_Static_assert(sizeof(pqfoundry_image_info_t) == 12, "image info must be 12 bytes");
_Static_assert(offsetof(pqfoundry_image_info_t, svn) == 0, "image svn offset");
_Static_assert(offsetof(pqfoundry_image_info_t, image_size) == 4, "image size offset");
_Static_assert(offsetof(pqfoundry_image_info_t, algorithm) == 8, "image algorithm offset");
_Static_assert(offsetof(pqfoundry_image_info_t, reserved) == 9, "image reserved offset");
_Static_assert(sizeof(pqfoundry_ceremony_t) == 8, "handle must be 64 bits");
_Static_assert(PQFOUNDRY_OK == 0, "success status must be zero");
_Static_assert(PQFOUNDRY_CEREMONY_APPROVED == 2, "approved state value");

static int32_t verify_tag(void *context,
                          const uint8_t *signer_id,
                          uint8_t role,
                          uint8_t decision,
                          const uint8_t *transcript_digest,
                          const uint8_t *attestation) {
    (void)context;
    (void)signer_id;
    (void)role;
    (void)decision;
    (void)transcript_digest;
    if (attestation == NULL) {
        return -1;
    }
    return attestation[0] == 0x42 ? 0 : -1;
}

int main(void) {
    pqfoundry_ceremony_t handle = 0;
    pqfoundry_error_t error = pqfoundry_ceremony_create(2, 3, 0, &handle);
    assert(error.code == PQFOUNDRY_OK);
    assert(handle != 0);
    assert(pqfoundry_abi_version() == PQFOUNDRY_ABI_VERSION);

    pqfoundry_quorum_policy_t policy = {0};
    error = pqfoundry_ceremony_policy(handle, &policy);
    assert(error.code == PQFOUNDRY_OK);
    assert(policy.threshold == 2);
    assert(policy.total == 3);
    assert(policy.max_rejections == 0);
    assert(policy.reserved == 0);

    uint8_t state = 0xFF;
    error = pqfoundry_ceremony_state(handle, &state);
    assert(error.code == PQFOUNDRY_OK);
    assert(state == PQFOUNDRY_CEREMONY_DRAFT);
    assert(pqfoundry_ceremony_begin(handle).code == PQFOUNDRY_OK);

    uint8_t digest[PQFOUNDRY_DIGEST_BYTES] = {0};
    error = pqfoundry_ceremony_transcript_digest(handle, digest);
    assert(error.code == PQFOUNDRY_OK);

    pqfoundry_approval_t approval = {0};
    memset(approval.signer_id, 1, sizeof approval.signer_id);
    memcpy(approval.transcript_digest, digest, sizeof digest);
    memset(approval.attestation, 0x42, sizeof approval.attestation);
    error = pqfoundry_ceremony_submit(handle, &approval);
    assert(error.code == PQFOUNDRY_OK);

    memset(approval.signer_id, 2, sizeof approval.signer_id);
    error = pqfoundry_ceremony_submit(handle, &approval);
    assert(error.code == PQFOUNDRY_OK);

    pqfoundry_verifier_t verifier = {.verify = verify_tag, .context = NULL};
    pqfoundry_ceremony_outcome_t outcome = {0};
    error = pqfoundry_ceremony_finalize(handle, &verifier, &outcome);
    assert(error.code == PQFOUNDRY_OK);
    assert(outcome.state == PQFOUNDRY_CEREMONY_APPROVED);
    assert(outcome.approvals == 2);
    assert(outcome.rejections == 0);
    assert(outcome.reserved == 0);

    assert(pqfoundry_ceremony_audit_verify(handle).code == PQFOUNDRY_OK);
    assert(pqfoundry_ceremony_destroy(handle).code == PQFOUNDRY_OK);
    assert(pqfoundry_ceremony_destroy(handle).code == PQFOUNDRY_INVALID_ARGUMENT);
    assert(pqfoundry_ceremony_create(1, 1, 0, NULL).code == PQFOUNDRY_INVALID_ARGUMENT);
    return 0;
}

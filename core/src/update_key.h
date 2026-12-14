// Public key that trap updates must be signed with (Ed25519, 32 bytes).
// Written by tools/sign_traps.py --init. All zeros: no key yet, online updates off.
#pragma once
#include <stdint.h>

static const uint8_t UPDATE_KEY[32] = {0};

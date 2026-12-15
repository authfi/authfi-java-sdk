package io.authfi.auth;

import java.io.IOException;
import java.util.List;

/** Where a verifier finds the issuer's post-quantum keys; they are published apart from the classical JWKS. */
interface PqKeySource {

    /**
     * Returns every published key carrying {@code kid}.
     *
     * @param kid the key id from the token header
     * @return the matching keys, empty when the issuer publishes none with that id
     * @throws IOException when the key set cannot be fetched and no usable copy is cached
     */
    List<PqKey> keysFor(String kid) throws IOException;
}

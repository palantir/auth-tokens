/*
 * (c) Copyright 2016 Palantir Technologies Inc. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.palantir.tokens.auth;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import com.palantir.logsafe.Safe;
import com.palantir.logsafe.SafeArg;
import com.palantir.logsafe.exceptions.SafeIllegalArgumentException;
import com.palantir.logsafe.logger.SafeLogger;
import com.palantir.logsafe.logger.SafeLoggerFactory;
import java.io.IOException;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import org.immutables.value.Value;

/**
 * Represents the parsed form of a JWT but does not verify the token signature.
 * <p>
 * The information provided by this class should not be used for any security-sensitive
 * application unless verified through some other process (e.g. by querying another
 * service known to perform validation).
 * <p>
 * An anticipated use of this class is making a best-effort user id extraction for
 * logging.
 */
@Safe
@Value.Immutable(builder = false, copy = false)
@ImmutablesStyle
public abstract class UnverifiedJsonWebToken {

    private static final ObjectReader READER = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .readerFor(JwtPayload.class);

    private static final SafeLogger log = SafeLoggerFactory.get(UnverifiedJsonWebToken.class);

    /**
     * Returns the unverified user id, i.e., the "sub" claim, of the JWT.
     */
    @Safe
    @Value.Parameter
    public abstract String getUnverifiedUserId();

    /**
     * Returns the unverified session id, i.e. the "sid" claim, of the JWT
     * or absent if the JWT does not contain the "sid" claim.
     */
    @Safe
    @Value.Parameter
    public abstract Optional<String> getUnverifiedSessionId();

    /**
     * Returns the unverified token id, i.e. the "jti" claim, of the JWT
     * or absent if the JWT does not contain the "jti" claim.
     */
    @Safe
    @Value.Parameter
    public abstract Optional<String> getUnverifiedTokenId();

    /**
     * Returns the unverified organization id, i.e. the "org" claim, of the JWT
     * or absent if the JWT does not contain the "org" claim.
     */
    @Safe
    @Value.Parameter
    public abstract Optional<String> getUnverifiedOrganizationId();

    /**
     * Returns the unverified first-party service name, i.e. the "svc" claim, of the JWT
     * or absent if the JWT does not contain the "svc" claim.
     */
    @Safe
    @Value.Parameter
    public abstract Optional<String> getUnverifiedService();

    /**
     * Does a lower cost check on the structure of string provided
     * before attempting to create an {@link UnverifiedJsonWebToken}.
     */
    public static Optional<UnverifiedJsonWebToken> tryParse(String rawAuthHeader) {
        int firstDot = rawAuthHeader.indexOf('.');
        int secondDot = findPayloadEnd(rawAuthHeader, firstDot);
        if (secondDot < 0) {
            return Optional.empty();
        }
        if (!BearerToken.isValid(rawAuthHeader, AuthHeader.tokenStart(rawAuthHeader))) {
            log.debug("Unable to process auth header.");
            return Optional.empty();
        }
        try {
            return Optional.of(parsePayload(rawAuthHeader.substring(firstDot + 1, secondDot)));
        } catch (Throwable t) {
            log.debug("Unable to process auth header.", t);
            return Optional.empty();
        }
    }

    // Return the second dot only if there are exactly three segments, including empty ones.
    private static int findPayloadEnd(String input, int firstDot) {
        if (firstDot < 0) {
            return -1;
        }
        int secondDot = input.indexOf('.', firstDot + 1);
        return secondDot >= 0 && input.indexOf('.', secondDot + 1) < 0 ? secondDot : -1;
    }

    /**
     * Attempts to create an {@link UnverifiedJsonWebToken} from provided {@link BearerToken}.
     * <p>
     * The information provided by this class should not be used for any security-sensitive
     * application unless verified through some other process (e.g. by querying another
     * service known to perform validation).
     * <p>
     * An anticipated use of this class is making a best-effort user id extraction for logging.
     */
    public static UnverifiedJsonWebToken of(BearerToken token) {
        String value = token.getToken();
        int firstDot = value.indexOf('.');
        int secondDot = findPayloadEnd(value, firstDot);
        if (secondDot < 0) {
            int segments = 1;
            for (int dot = firstDot; dot >= 0; dot = value.indexOf('.', dot + 1)) {
                segments++;
            }
            throw new SafeIllegalArgumentException(
                    "Invalid JWT: expected 3 segments", SafeArg.of("segmentsCount", segments));
        }
        return parsePayload(value.substring(firstDot + 1, secondDot));
    }

    private static UnverifiedJsonWebToken parsePayload(String encodedPayload) {
        JwtPayload payload = extractPayload(encodedPayload);

        return ImmutableUnverifiedJsonWebToken.of(
                UuidStringConverter.toString(payload.sub),
                Optional.ofNullable(payload.sid).map(UuidStringConverter::toString),
                Optional.ofNullable(payload.jti).map(UuidStringConverter::toString),
                Optional.ofNullable(payload.org).map(UuidStringConverter::toString),
                Optional.ofNullable(payload.svc));
    }

    private static JwtPayload extractPayload(String payload) {
        try {
            return READER.readValue(Base64.getUrlDecoder().decode(payload));
        } catch (IllegalArgumentException | IOException e) {
            throw new SafeIllegalArgumentException("Invalid JWT: cannot parse payload", e);
        }
    }

    private static final class JwtPayload {

        @JsonProperty("sub")
        private UUID sub;

        @JsonProperty("sid")
        private UUID sid;

        @JsonProperty("jti")
        private UUID jti;

        @JsonProperty("org")
        private UUID org;

        @JsonProperty("svc")
        private String svc;
    }
}

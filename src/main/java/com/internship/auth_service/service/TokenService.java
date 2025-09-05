package com.internship.auth_service.service;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Date;
import java.util.UUID;

@Service
public class TokenService {
    private final byte[] secret;
    private final long accessTtlSeconds;
    private final long refreshTtlSeconds;

    public TokenService(
            @Value("${auth.jwt.secret}") String secret,
            @Value("${auth.jwt.access-ttl-seconds:900}") long accessTtlSeconds,
            @Value("${auth.jwt.refresh-ttl-seconds:604800}") long refreshTtlSeconds
    ) {
        this.secret = secret.getBytes();
        this.accessTtlSeconds = accessTtlSeconds;
        this.refreshTtlSeconds = refreshTtlSeconds;
    }

    public String createAccessToken(String subject) {
        return createToken(subject, accessTtlSeconds, "access");
    }

    public String createRefreshToken(String subject) {
        return createToken(subject, refreshTtlSeconds, "refresh");
    }

    public boolean isValid(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            JWSVerifier verifier = new MACVerifier(secret);
            if (!jwt.verify(verifier)) return false;
            Date exp = jwt.getJWTClaimsSet().getExpirationTime();
            return exp != null && exp.toInstant().isAfter(Instant.now());
        } catch (Exception e) {
            return false;
        }
    }

    public String getSubject(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            return jwt.getJWTClaimsSet().getSubject();
        } catch (Exception e) {
            return null;
        }
    }

    private String createToken(String subject, long ttlSeconds, String type) {
        try {
            Instant now = Instant.now();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .jwtID(UUID.randomUUID().toString())
                    .subject(subject)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(ttlSeconds)))
                    .claim("typ", type)
                    .build();
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build();
            SignedJWT jwt = new SignedJWT(header, claims);
            JWSSigner signer = new MACSigner(secret);
            jwt.sign(signer);
            return jwt.serialize();
        } catch (Exception e) {
            throw new RuntimeException("Failed to create token", e);
        }
    }
}
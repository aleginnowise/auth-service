package com.internship.auth_service.service;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TokenServiceTest {
    @Test
    void createAndValidateAccessToken() {
        TokenService svc = new TokenService(
                "d7c2f8c4a1e94a8f9b3e2c7d1f0a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2",
                300,
                3600
        );
        String token = svc.createAccessToken("alice");
        assertThat(token).isNotBlank();
        assertThat(svc.isValid(token)).isTrue();
        assertThat(svc.getSubject(token)).isEqualTo("alice");
    }

    @Test
    void createAndValidateRefreshToken() {
        TokenService svc = new TokenService(
                "d7c2f8c4a1e94a8f9b3e2c7d1f0a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2",
                300,
                3600
        );
        String token = svc.createRefreshToken("bob");
        assertThat(token).isNotBlank();
        assertThat(svc.isValid(token)).isTrue();
        assertThat(svc.getSubject(token)).isEqualTo("bob");
    }
}

package com.internship.auth_service.service;

import com.internship.auth_service.model.UserCredential;
import com.internship.auth_service.repository.UserCredentialRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.time.OffsetDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

class AuthServiceTest {
    UserCredentialRepository repo;
    TokenService tokenService;
    AuthService service;

    @BeforeEach
    void setUp() {
        repo = Mockito.mock(UserCredentialRepository.class);
        tokenService = new TokenService("d7c2f8c4a1e94a8f9b3e2c7d1f0a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2", 300, 3600);
        service = new AuthService(repo, tokenService);
    }

    @Test
    void loginReturnsTokens_WhenCredentialsValid() {
        UserCredential u = new UserCredential();
        u.setUsername("user");
        u.setPasswordHash(new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12).encode("pass"));
        u.setCreatedAt(OffsetDateTime.now());
        when(repo.findByUsername("user")).thenReturn(Optional.of(u));

        AuthService.TokenPair pair = service.login("user", "pass");
        assertThat(pair.accessToken()).isNotBlank();
        assertThat(pair.refreshToken()).isNotBlank();
        assertThat(tokenService.isValid(pair.accessToken())).isTrue();
    }

    @Test
    void loginThrows_WhenPasswordInvalid() {
        UserCredential u = new UserCredential();
        u.setUsername("user");
        u.setPasswordHash(new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12).encode("pass"));
        u.setCreatedAt(OffsetDateTime.now());
        when(repo.findByUsername("user")).thenReturn(Optional.of(u));

        assertThatThrownBy(() -> service.login("user", "wrong"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void refreshReturnsNewTokens_WhenRefreshValid() {
        String refresh = tokenService.createRefreshToken("user");
        AuthService.TokenPair pair = service.refresh(refresh);
        assertThat(pair.accessToken()).isNotBlank();
        assertThat(pair.refreshToken()).isNotBlank();
    }
}

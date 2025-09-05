package com.internship.auth_service.service;

import com.internship.auth_service.model.UserCredential;
import com.internship.auth_service.repository.UserCredentialRepository;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;

@Service
public class AuthService {
    private final UserCredentialRepository repository;
    private final BCryptPasswordEncoder passwordEncoder;
    private final TokenService tokenService;

    public AuthService(UserCredentialRepository repository, TokenService tokenService) {
        this.repository = repository;
        this.tokenService = tokenService;
        this.passwordEncoder = new BCryptPasswordEncoder(12);
    }

    @Transactional
    public void register(String username, String rawPassword) {
        repository.findByUsername(username).ifPresent(u -> { throw new IllegalStateException("username_taken"); });
        UserCredential u = new UserCredential();
        u.setUsername(username);
        u.setPasswordHash(passwordEncoder.encode(rawPassword));
        u.setCreatedAt(OffsetDateTime.now());
        repository.save(u);
    }

    @Transactional(readOnly = true)
    public TokenPair login(String username, String rawPassword) {
        UserCredential u = repository.findByUsername(username).orElseThrow(() -> new IllegalArgumentException("bad_credentials"));
        if (!passwordEncoder.matches(rawPassword, u.getPasswordHash())) throw new IllegalArgumentException("bad_credentials");
        String access = tokenService.createAccessToken(username);
        String refresh = tokenService.createRefreshToken(username);
        return new TokenPair(access, refresh);
    }

    @Transactional(readOnly = true)
    public TokenPair refresh(String refreshToken) {
        if (!tokenService.isValid(refreshToken)) throw new IllegalArgumentException("invalid_token");
        String sub = tokenService.getSubject(refreshToken);
        String access = tokenService.createAccessToken(sub);
        String refresh = tokenService.createRefreshToken(sub);
        return new TokenPair(access, refresh);
    }

    public record TokenPair(String accessToken, String refreshToken) {}
}
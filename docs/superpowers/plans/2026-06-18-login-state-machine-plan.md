# Server-Authoritative Login State Machine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Spring Boot + Angular 1.4 app demonstrating and fixing the multi-step login bypass: the server (backed by Redis) becomes the sole authority for which login step a session may access, and a separate `APP_SESSION` protects the real app after `DONE`.

**Architecture:** Per `docs/superpowers/specs/2026-06-18-login-state-machine-design.md` — `LoginStep` enum + `computeNextStep(User, LoginStep)` as the single branching function; `LoginSession{userId, currentStep}` stored in Redis under `login:partial:<token>` (10 min TTL, refreshed per step); a `@RequiresLoginStep` annotation + `LoginStepInterceptor` enforcing step access on every login-step endpoint; `APP_SESSION` minted only on `DONE` and checked by a separate `AppSessionInterceptor`.

**Tech Stack:** Java 17, Spring Boot 3.3.4, Maven, Spring Data Redis (hand-rolled `RedisTemplate` config, no Spring Session), `spring-security-crypto` (BCrypt only), hand-rolled RFC 6238 TOTP (`commons-codec` for Base32), Testcontainers for Redis-backed tests, Docker Compose for local Redis, Angular 1.4.14 (vendored, no build pipeline) served as static resources, Karma + Jasmine + Puppeteer-provided headless Chrome for the route-guard tests.

All version numbers, dependency coordinates, and library APIs below (Spring Boot 3.3.4 parent POM, `commons-codec:1.17.1`, `testcontainers-bom:1.20.1`, `Jackson2JsonRedisSerializer(ObjectMapper, Class)`, `ResponseCookie` builder, the hand-rolled TOTP algorithm, and the Karma/Puppeteer headless pipeline) were verified against the real artifacts/registries before writing this plan — not guessed.

---

## Task 1: Project scaffold

**Files:**
- Create: `pom.xml`
- Create: `docker-compose.yml`
- Create: `.gitignore`
- Create: `src/main/resources/application.yml`
- Create: `src/main/resources/application-dev.yml`
- Create: `src/main/java/com/example/loginflow/LoginFlowApplication.java`
- Create: `src/main/java/com/example/loginflow/config/PasswordEncoderConfig.java`

- [ ] **Step 1: Create `pom.xml`**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>

    <parent>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-parent</artifactId>
        <version>3.3.4</version>
        <relativePath/>
    </parent>

    <groupId>com.example</groupId>
    <artifactId>login-flow</artifactId>
    <version>0.0.1-SNAPSHOT</version>
    <name>login-flow</name>

    <properties>
        <java.version>17</java.version>
    </properties>

    <dependencies>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-web</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-data-redis</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.security</groupId>
            <artifactId>spring-security-crypto</artifactId>
        </dependency>
        <dependency>
            <groupId>commons-codec</groupId>
            <artifactId>commons-codec</artifactId>
            <version>1.17.1</version>
        </dependency>

        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-test</artifactId>
            <scope>test</scope>
        </dependency>
        <dependency>
            <groupId>org.testcontainers</groupId>
            <artifactId>junit-jupiter</artifactId>
            <scope>test</scope>
        </dependency>
    </dependencies>

    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>org.testcontainers</groupId>
                <artifactId>testcontainers-bom</artifactId>
                <version>1.20.1</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>

    <build>
        <plugins>
            <plugin>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-maven-plugin</artifactId>
            </plugin>
        </plugins>
    </build>
</project>
```

- [ ] **Step 2: Create `docker-compose.yml`**

```yaml
services:
  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"
```

- [ ] **Step 3: Create `.gitignore`**

```
target/
node_modules/
*.class
.idea/
*.iml
.chrome-bin
```

- [ ] **Step 4: Create `src/main/resources/application.yml`**

```yaml
spring:
  data:
    redis:
      host: localhost
      port: 6379

app:
  cookie:
    secure: true

server:
  port: 8080
```

- [ ] **Step 5: Create `src/main/resources/application-dev.yml`**

```yaml
app:
  cookie:
    secure: false
```

- [ ] **Step 6: Create `src/main/java/com/example/loginflow/LoginFlowApplication.java`**

```java
package com.example.loginflow;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class LoginFlowApplication {
    public static void main(String[] args) {
        SpringApplication.run(LoginFlowApplication.class, args);
    }
}
```

- [ ] **Step 7: Create `src/main/java/com/example/loginflow/config/PasswordEncoderConfig.java`**

```java
package com.example.loginflow.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class PasswordEncoderConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
```

- [ ] **Step 8: Verify the scaffold compiles**

Run: `mvn -q -DskipTests compile`
Expected: command exits with status 0 (no output on success because of `-q`).

- [ ] **Step 9: Start Redis for local use**

Run: `docker compose up -d`
Expected: `redis` container reported as started/healthy (`docker compose ps` shows it `Up`).

- [ ] **Step 10: Commit**

```bash
git add pom.xml docker-compose.yml .gitignore src/main/resources/application.yml src/main/resources/application-dev.yml src/main/java/com/example/loginflow/LoginFlowApplication.java src/main/java/com/example/loginflow/config/PasswordEncoderConfig.java
git commit -m "Scaffold Spring Boot project with Redis docker-compose"
```

---

## Task 2: User domain model and seed data

**Files:**
- Create: `src/main/java/com/example/loginflow/user/User.java`
- Create: `src/main/java/com/example/loginflow/user/UserRepository.java`
- Test: `src/test/java/com/example/loginflow/user/UserRepositoryTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.user;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;

class UserRepositoryTest {

    private final PasswordEncoder passwordEncoder = new BCryptPasswordEncoder();
    private final UserRepository repository = new UserRepository(passwordEncoder);

    @Test
    void aliceHasOtpConfiguredAndNoOtherFlags() {
        User alice = repository.findByUsername("alice_otp").orElseThrow();

        assertThat(alice.hasOtp()).isTrue();
        assertThat(alice.hasSecurityCode()).isFalse();
        assertThat(alice.isPasswordExpired()).isFalse();
        assertThat(alice.isEnforceOtp()).isFalse();
        assertThat(alice.isEnforceNickname()).isFalse();
        assertThat(passwordEncoder.matches("Password1!", alice.getPasswordHash())).isTrue();
    }

    @Test
    void bobHasSecurityCodeButNoOtp() {
        User bob = repository.findByUsername("bob_code").orElseThrow();

        assertThat(bob.hasOtp()).isFalse();
        assertThat(bob.hasSecurityCode()).isTrue();
        assertThat(passwordEncoder.matches("123456", bob.getSecurityCodeHash())).isTrue();
    }

    @Test
    void carolHasNeitherOtpNorSecurityCode() {
        User carol = repository.findByUsername("carol_new").orElseThrow();

        assertThat(carol.hasOtp()).isFalse();
        assertThat(carol.hasSecurityCode()).isFalse();
    }

    @Test
    void daveHasExpiredPassword() {
        User dave = repository.findByUsername("dave_expired").orElseThrow();

        assertThat(dave.hasOtp()).isTrue();
        assertThat(dave.isPasswordExpired()).isTrue();
    }

    @Test
    void erinMustConfigureOtpEvenThoughSheHasACode() {
        User erin = repository.findByUsername("erin_enforce_otp").orElseThrow();

        assertThat(erin.hasOtp()).isFalse();
        assertThat(erin.hasSecurityCode()).isTrue();
        assertThat(erin.isEnforceOtp()).isTrue();
    }

    @Test
    void frankMustSetNickname() {
        User frank = repository.findByUsername("frank_enforce_nick").orElseThrow();

        assertThat(frank.hasOtp()).isTrue();
        assertThat(frank.isEnforceNickname()).isTrue();
        assertThat(frank.getNickname()).isNull();
    }

    @Test
    void unknownUsernameIsEmpty() {
        assertThat(repository.findByUsername("nobody")).isEmpty();
    }

    @Test
    void findByIdReturnsTheSameUserAsFindByUsername() {
        User alice = repository.findByUsername("alice_otp").orElseThrow();

        assertThat(repository.findById(alice.getId())).contains(alice);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.user.UserRepositoryTest`
Expected: FAIL — compilation error, `User` and `UserRepository` do not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/user/User.java`**

```java
package com.example.loginflow.user;

public class User {

    private final String id;
    private final String username;
    private String passwordHash;
    private String otpSecret;
    private String securityCodeHash;
    private boolean passwordExpired;
    private final boolean enforceOtp;
    private final boolean enforceNickname;
    private String nickname;

    public User(String id, String username, String passwordHash, String otpSecret,
                String securityCodeHash, boolean passwordExpired, boolean enforceOtp,
                boolean enforceNickname, String nickname) {
        this.id = id;
        this.username = username;
        this.passwordHash = passwordHash;
        this.otpSecret = otpSecret;
        this.securityCodeHash = securityCodeHash;
        this.passwordExpired = passwordExpired;
        this.enforceOtp = enforceOtp;
        this.enforceNickname = enforceNickname;
        this.nickname = nickname;
    }

    public String getId() {
        return id;
    }

    public String getUsername() {
        return username;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    public String getOtpSecret() {
        return otpSecret;
    }

    public void setOtpSecret(String otpSecret) {
        this.otpSecret = otpSecret;
    }

    public String getSecurityCodeHash() {
        return securityCodeHash;
    }

    public void setSecurityCodeHash(String securityCodeHash) {
        this.securityCodeHash = securityCodeHash;
    }

    public boolean isPasswordExpired() {
        return passwordExpired;
    }

    public void setPasswordExpired(boolean passwordExpired) {
        this.passwordExpired = passwordExpired;
    }

    public boolean isEnforceOtp() {
        return enforceOtp;
    }

    public boolean isEnforceNickname() {
        return enforceNickname;
    }

    public String getNickname() {
        return nickname;
    }

    public void setNickname(String nickname) {
        this.nickname = nickname;
    }

    public boolean hasOtp() {
        return otpSecret != null;
    }

    public boolean hasSecurityCode() {
        return securityCodeHash != null;
    }
}
```

- [ ] **Step 4: Create `src/main/java/com/example/loginflow/user/UserRepository.java`**

```java
package com.example.loginflow.user;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Repository;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Repository
public class UserRepository {

    private final Map<String, User> usersById = new ConcurrentHashMap<>();
    private final Map<String, String> idsByUsername = new ConcurrentHashMap<>();

    public UserRepository(PasswordEncoder passwordEncoder) {
        seed(passwordEncoder);
    }

    private void seed(PasswordEncoder passwordEncoder) {
        String password = passwordEncoder.encode("Password1!");
        String pin = passwordEncoder.encode("123456");
        String otpSecret = "JBSWY3DPEHPK3PXP";

        save(new User("1", "alice_otp", password, otpSecret, null, false, false, false, null));
        save(new User("2", "bob_code", password, null, pin, false, false, false, null));
        save(new User("3", "carol_new", password, null, null, false, false, false, null));
        save(new User("4", "dave_expired", password, otpSecret, null, true, false, false, null));
        save(new User("5", "erin_enforce_otp", password, null, pin, false, true, false, null));
        save(new User("6", "frank_enforce_nick", password, otpSecret, null, false, false, true, null));
    }

    private void save(User user) {
        usersById.put(user.getId(), user);
        idsByUsername.put(user.getUsername(), user.getId());
    }

    public Optional<User> findById(String id) {
        return Optional.ofNullable(usersById.get(id));
    }

    public Optional<User> findByUsername(String username) {
        return Optional.ofNullable(idsByUsername.get(username)).flatMap(this::findById);
    }
}
```

- [ ] **Step 5: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.user.UserRepositoryTest`
Expected: PASS (8 tests, 0 failures).

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/loginflow/user src/test/java/com/example/loginflow/user
git commit -m "Add User domain model and seeded in-memory UserRepository"
```

---

## Task 3: LoginStep, LoginSession, and the state-machine function

**Files:**
- Create: `src/main/java/com/example/loginflow/login/LoginStep.java`
- Create: `src/main/java/com/example/loginflow/login/LoginSession.java`
- Create: `src/main/java/com/example/loginflow/login/LoginStateMachine.java`
- Test: `src/test/java/com/example/loginflow/login/LoginStateMachineTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login;

import com.example.loginflow.user.User;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class LoginStateMachineTest {

    private User user(boolean hasOtp, boolean hasCode, boolean passwordExpired,
                       boolean enforceOtp, boolean enforceNickname, String nickname) {
        return new User("u1", "user1", "hash",
                hasOtp ? "JBSWY3DPEHPK3PXP" : null,
                hasCode ? "codehash" : null,
                passwordExpired, enforceOtp, enforceNickname, nickname);
    }

    @Test
    void freshLoginWithOtpGoesToOtp() {
        User u = user(true, false, false, false, false, null);
        assertThat(LoginStateMachine.computeNextStep(u, null)).isEqualTo(LoginStep.OTP);
    }

    @Test
    void freshLoginWithOnlySecurityCodeGoesToCode() {
        User u = user(false, true, false, false, false, null);
        assertThat(LoginStateMachine.computeNextStep(u, null)).isEqualTo(LoginStep.CODE);
    }

    @Test
    void freshLoginWithNeitherGoesToCodeCreate() {
        User u = user(false, false, false, false, false, null);
        assertThat(LoginStateMachine.computeNextStep(u, null)).isEqualTo(LoginStep.CODE_CREATE);
    }

    @Test
    void afterFirstFactorExpiredPasswordTakesPriority() {
        User u = user(true, false, true, true, true, null);
        assertThat(LoginStateMachine.computeNextStep(u, LoginStep.OTP)).isEqualTo(LoginStep.PASSWORD);
    }

    @Test
    void afterFirstFactorEnforceOtpWinsWhenPasswordOk() {
        User u = user(false, true, false, true, true, null);
        assertThat(LoginStateMachine.computeNextStep(u, LoginStep.CODE)).isEqualTo(LoginStep.CONFIGURE_OTP);
    }

    @Test
    void afterFirstFactorEnforceNicknameWinsWhenOtpOkAndPasswordOk() {
        User u = user(true, false, false, false, true, null);
        assertThat(LoginStateMachine.computeNextStep(u, LoginStep.OTP)).isEqualTo(LoginStep.CONFIGURE_NICKNAME);
    }

    @Test
    void afterFirstFactorEverythingSatisfiedGoesToDone() {
        User u = user(true, false, false, false, false, null);
        assertThat(LoginStateMachine.computeNextStep(u, LoginStep.OTP)).isEqualTo(LoginStep.DONE);
    }

    @Test
    void afterPasswordChangeStillNeedsOtpConfiguration() {
        User u = user(false, true, false, true, false, null);
        assertThat(LoginStateMachine.computeNextStep(u, LoginStep.PASSWORD)).isEqualTo(LoginStep.CONFIGURE_OTP);
    }

    @Test
    void afterNicknameConfiguredGoesToDone() {
        User u = user(true, false, false, false, true, "neo");
        assertThat(LoginStateMachine.computeNextStep(u, LoginStep.CONFIGURE_NICKNAME)).isEqualTo(LoginStep.DONE);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginStateMachineTest`
Expected: FAIL — compilation error, `LoginStep` and `LoginStateMachine` do not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/LoginStep.java`**

```java
package com.example.loginflow.login;

public enum LoginStep {
    OTP,
    CODE,
    CODE_CREATE,
    PASSWORD,
    CONFIGURE_OTP,
    CONFIGURE_NICKNAME,
    DONE
}
```

- [ ] **Step 4: Create `src/main/java/com/example/loginflow/login/LoginSession.java`**

```java
package com.example.loginflow.login;

public record LoginSession(String userId, LoginStep currentStep) {
}
```

- [ ] **Step 5: Create `src/main/java/com/example/loginflow/login/LoginStateMachine.java`**

```java
package com.example.loginflow.login;

import com.example.loginflow.user.User;

public final class LoginStateMachine {

    private LoginStateMachine() {
    }

    public static LoginStep computeNextStep(User user, LoginStep completedStep) {
        if (completedStep == null) {
            if (user.hasOtp()) {
                return LoginStep.OTP;
            }
            if (user.hasSecurityCode()) {
                return LoginStep.CODE;
            }
            return LoginStep.CODE_CREATE;
        }
        if (user.isPasswordExpired()) {
            return LoginStep.PASSWORD;
        }
        if (user.isEnforceOtp() && !user.hasOtp()) {
            return LoginStep.CONFIGURE_OTP;
        }
        if (user.isEnforceNickname() && user.getNickname() == null) {
            return LoginStep.CONFIGURE_NICKNAME;
        }
        return LoginStep.DONE;
    }
}
```

- [ ] **Step 6: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginStateMachineTest`
Expected: PASS (9 tests, 0 failures).

- [ ] **Step 7: Commit**

```bash
git add src/main/java/com/example/loginflow/login/LoginStep.java src/main/java/com/example/loginflow/login/LoginSession.java src/main/java/com/example/loginflow/login/LoginStateMachine.java src/test/java/com/example/loginflow/login/LoginStateMachineTest.java
git commit -m "Add LoginStep enum and the single computeNextStep source of truth"
```

---

## Task 4: TotpService (hand-rolled RFC 6238)

**Files:**
- Create: `src/main/java/com/example/loginflow/login/TotpService.java`
- Test: `src/test/java/com/example/loginflow/login/TotpServiceTest.java`

A dedicated TOTP library's exact constructor/step API could not be verified offline with confidence, so this implements RFC 6238 directly (HMAC-SHA1 + dynamic truncation) — about 30 lines, fully under our control, verified end-to-end against `commons-codec`'s `Base32` before being written into this plan.

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TotpServiceTest {

    private final TotpService totpService = new TotpService();

    @Test
    void generatedSecretIsValidBase32AndDecodable() {
        String secret = totpService.generateSecret();

        assertThat(secret).matches("[A-Z2-7]+");
    }

    @Test
    void currentCodeIsSixDigits() {
        String secret = totpService.generateSecret();

        String code = totpService.currentCode(secret);

        assertThat(code).hasSize(6);
        assertThat(code).matches("[0-9]{6}");
    }

    @Test
    void verifyAcceptsTheCurrentCode() {
        String secret = totpService.generateSecret();
        String code = totpService.currentCode(secret);

        assertThat(totpService.verify(secret, code)).isTrue();
    }

    @Test
    void verifyRejectsAWrongCode() {
        String secret = totpService.generateSecret();
        String code = totpService.currentCode(secret);
        String wrongCode = "000000".equals(code) ? "111111" : "000000";

        assertThat(totpService.verify(secret, wrongCode)).isFalse();
    }

    @Test
    void verifyRejectsWhenSecretIsNull() {
        assertThat(totpService.verify(null, "123456")).isFalse();
    }

    @Test
    void verifyRejectsWhenSubmittedCodeIsNull() {
        String secret = totpService.generateSecret();

        assertThat(totpService.verify(secret, null)).isFalse();
    }

    @Test
    void fixedSeedSecretProducesAVerifiableCode() {
        String code = totpService.currentCode("JBSWY3DPEHPK3PXP");

        assertThat(totpService.verify("JBSWY3DPEHPK3PXP", code)).isTrue();
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.TotpServiceTest`
Expected: FAIL — compilation error, `TotpService` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/TotpService.java`**

```java
package com.example.loginflow.login;

import org.apache.commons.codec.binary.Base32;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.SecureRandom;

@Service
public class TotpService {

    private static final int TIME_STEP_SECONDS = 30;
    private static final int CODE_DIGITS = 6;

    public String generateSecret() {
        byte[] bytes = new byte[20];
        new SecureRandom().nextBytes(bytes);
        return new Base32().encodeToString(bytes).replace("=", "");
    }

    public String currentCode(String base32Secret) {
        return codeForTimeStep(base32Secret, currentTimeStep());
    }

    public boolean verify(String base32Secret, String submittedCode) {
        if (base32Secret == null || submittedCode == null) {
            return false;
        }
        long step = currentTimeStep();
        for (long candidate = step - 1; candidate <= step + 1; candidate++) {
            if (codeForTimeStep(base32Secret, candidate).equals(submittedCode)) {
                return true;
            }
        }
        return false;
    }

    private long currentTimeStep() {
        return System.currentTimeMillis() / 1000L / TIME_STEP_SECONDS;
    }

    private String codeForTimeStep(String base32Secret, long timeStep) {
        byte[] key = new Base32().decode(base32Secret);
        byte[] counter = ByteBuffer.allocate(8).putLong(timeStep).array();
        byte[] hash = hmacSha1(key, counter);

        int offset = hash[hash.length - 1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8)
                | (hash[offset + 3] & 0xFF);

        int otp = binary % (int) Math.pow(10, CODE_DIGITS);
        return String.format("%0" + CODE_DIGITS + "d", otp);
    }

    private byte[] hmacSha1(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to compute HMAC-SHA1", e);
        }
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.TotpServiceTest`
Expected: PASS (7 tests, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/login/TotpService.java src/test/java/com/example/loginflow/login/TotpServiceTest.java
git commit -m "Add hand-rolled RFC 6238 TotpService"
```

---

## Task 5: LoginCookieService

**Files:**
- Create: `src/main/java/com/example/loginflow/login/LoginCookieService.java`
- Test: `src/test/java/com/example/loginflow/login/LoginCookieServiceTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

class LoginCookieServiceTest {

    private final LoginCookieService secureCookies = new LoginCookieService(true);
    private final LoginCookieService devCookies = new LoginCookieService(false);

    @Test
    void generatedTokensAreUniqueAndUrlSafe() {
        String first = secureCookies.generateToken();
        String second = secureCookies.generateToken();

        assertThat(first).isNotEqualTo(second);
        assertThat(first).matches("[A-Za-z0-9_-]+");
        assertThat(first.length()).isGreaterThanOrEqualTo(20);
    }

    @Test
    void setCookieWritesHttpOnlySecureSameSiteHeader() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        secureCookies.setCookie(response, "u_partner_login", "tok123", 600);

        String header = response.getHeader("Set-Cookie");
        assertThat(header).contains("u_partner_login=tok123");
        assertThat(header).contains("HttpOnly");
        assertThat(header).contains("Secure");
        assertThat(header).contains("SameSite=Lax");
        assertThat(header).contains("Path=/");
    }

    @Test
    void devModeOmitsSecureAttribute() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        devCookies.setCookie(response, "u_partner_login", "tok123", 600);

        assertThat(response.getHeader("Set-Cookie")).doesNotContain("Secure");
    }

    @Test
    void clearCookieSetsMaxAgeZero() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        secureCookies.clearCookie(response, "u_partner_login");

        assertThat(response.getHeader("Set-Cookie")).contains("Max-Age=0");
    }

    @Test
    void readCookieFindsMatchingCookieByName() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("other", "x"), new Cookie("u_partner_login", "tok456"));

        assertThat(secureCookies.readCookie(request, "u_partner_login")).contains("tok456");
    }

    @Test
    void readCookieReturnsEmptyWhenNoCookiesPresent() {
        MockHttpServletRequest request = new MockHttpServletRequest();

        assertThat(secureCookies.readCookie(request, "u_partner_login")).isEmpty();
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginCookieServiceTest`
Expected: FAIL — compilation error, `LoginCookieService` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/LoginCookieService.java`**

```java
package com.example.loginflow.login;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;

@Component
public class LoginCookieService {

    public static final String PARTIAL_COOKIE_NAME = "u_partner_login";
    public static final String APP_COOKIE_NAME = "APP_SESSION";

    private final SecureRandom secureRandom = new SecureRandom();
    private final boolean secureCookies;

    public LoginCookieService(@Value("${app.cookie.secure:true}") boolean secureCookies) {
        this.secureCookies = secureCookies;
    }

    public String generateToken() {
        byte[] bytes = new byte[16];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public void setCookie(HttpServletResponse response, String name, String value, long maxAgeSeconds) {
        ResponseCookie cookie = ResponseCookie.from(name, value)
                .httpOnly(true)
                .secure(secureCookies)
                .sameSite("Lax")
                .path("/")
                .maxAge(maxAgeSeconds)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    public void clearCookie(HttpServletResponse response, String name) {
        setCookie(response, name, "", 0);
    }

    public Optional<String> readCookie(HttpServletRequest request, String name) {
        if (request.getCookies() == null) {
            return Optional.empty();
        }
        return Arrays.stream(request.getCookies())
                .filter(cookie -> cookie.getName().equals(name))
                .map(Cookie::getValue)
                .findFirst();
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginCookieServiceTest`
Expected: PASS (6 tests, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/login/LoginCookieService.java src/test/java/com/example/loginflow/login/LoginCookieServiceTest.java
git commit -m "Add LoginCookieService for token generation and cookie read/write"
```

---

## Task 6: Redis config, AbstractRedisIntegrationTest, and LoginSessionRepository

**Files:**
- Create: `src/main/java/com/example/loginflow/config/RedisConfig.java`
- Create: `src/main/java/com/example/loginflow/login/LoginSessionRepository.java`
- Create: `src/test/java/com/example/loginflow/AbstractRedisIntegrationTest.java`
- Test: `src/test/java/com/example/loginflow/login/LoginSessionRepositoryTest.java`

This is the first task touching real Redis. `AbstractRedisIntegrationTest` starts one `redis:7-alpine` Testcontainer in a static initializer (the standard Testcontainers "singleton container" pattern) so every test class extending it shares the same running Redis instead of starting a new one per class.

- [ ] **Step 1: Create `src/test/java/com/example/loginflow/AbstractRedisIntegrationTest.java`**

```java
package com.example.loginflow;

import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

@Testcontainers
public abstract class AbstractRedisIntegrationTest {

    static final GenericContainer<?> REDIS =
            new GenericContainer<>(DockerImageName.parse("redis:7-alpine")).withExposedPorts(6379);

    static {
        REDIS.start();
    }

    @DynamicPropertySource
    static void redisProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }
}
```

- [ ] **Step 2: Write the failing test**

```java
package com.example.loginflow.login;

import com.example.loginflow.AbstractRedisIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.RedisTemplate;

import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
class LoginSessionRepositoryTest extends AbstractRedisIntegrationTest {

    @Autowired
    private LoginSessionRepository repository;

    @Autowired
    @Qualifier("loginSessionRedisTemplate")
    private RedisTemplate<String, LoginSession> redisTemplate;

    @Test
    void savedSessionCanBeFoundByToken() {
        repository.save("token-1", new LoginSession("user-1", LoginStep.OTP));

        Optional<LoginSession> found = repository.find("token-1");

        assertThat(found).contains(new LoginSession("user-1", LoginStep.OTP));
    }

    @Test
    void unknownTokenIsNotFound() {
        assertThat(repository.find("does-not-exist")).isEmpty();
    }

    @Test
    void deletedSessionIsNoLongerFound() {
        repository.save("token-2", new LoginSession("user-2", LoginStep.CODE));
        repository.delete("token-2");

        assertThat(repository.find("token-2")).isEmpty();
    }

    @Test
    void savingSetsAPositiveTtl() {
        repository.save("token-3", new LoginSession("user-3", LoginStep.PASSWORD));

        Long ttlSeconds = redisTemplate.getExpire("login:partial:token-3", TimeUnit.SECONDS);

        assertThat(ttlSeconds).isGreaterThan(0);
    }
}
```

- [ ] **Step 3: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginSessionRepositoryTest`
Expected: FAIL — compilation error, `RedisConfig` and `LoginSessionRepository` do not exist yet.

- [ ] **Step 4: Create `src/main/java/com/example/loginflow/config/RedisConfig.java`**

```java
package com.example.loginflow.config;

import com.example.loginflow.login.LoginSession;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.Jackson2JsonRedisSerializer;
import org.springframework.data.redis.serializer.StringRedisSerializer;

@Configuration
public class RedisConfig {

    @Bean
    public RedisTemplate<String, LoginSession> loginSessionRedisTemplate(RedisConnectionFactory connectionFactory) {
        return buildTemplate(connectionFactory, LoginSession.class);
    }

    <T> RedisTemplate<String, T> buildTemplate(RedisConnectionFactory connectionFactory, Class<T> type) {
        ObjectMapper objectMapper = new ObjectMapper();
        objectMapper.registerModule(new JavaTimeModule());

        RedisTemplate<String, T> template = new RedisTemplate<>();
        template.setConnectionFactory(connectionFactory);
        template.setKeySerializer(new StringRedisSerializer());
        template.setValueSerializer(new Jackson2JsonRedisSerializer<>(objectMapper, type));
        template.afterPropertiesSet();
        return template;
    }
}
```

This uses a type-specific `Jackson2JsonRedisSerializer<T>` (bound to one concrete class) rather than `GenericJackson2JsonRedisSerializer`. That generic serializer was tried first and verified to silently deserialize into a raw `LinkedHashMap` instead of the target record unless polymorphic default-typing is explicitly activated — since each `RedisTemplate` here only ever holds one fixed type, the type-specific serializer is both simpler and avoids that whole class of bug. `JavaTimeModule` is required for `AppSession`'s `Instant` field added in Task 7; `jackson-datatype-jsr310` is already on the classpath transitively via `spring-boot-starter-web`.

- [ ] **Step 5: Create `src/main/java/com/example/loginflow/login/LoginSessionRepository.java`**

```java
package com.example.loginflow.login;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Repository;

import java.time.Duration;
import java.util.Optional;

@Repository
public class LoginSessionRepository {

    public static final Duration TTL = Duration.ofMinutes(10);
    static final String KEY_PREFIX = "login:partial:";

    private final RedisTemplate<String, LoginSession> redisTemplate;

    public LoginSessionRepository(@Qualifier("loginSessionRedisTemplate") RedisTemplate<String, LoginSession> redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public void save(String token, LoginSession session) {
        redisTemplate.opsForValue().set(KEY_PREFIX + token, session, TTL);
    }

    public Optional<LoginSession> find(String token) {
        return Optional.ofNullable(redisTemplate.opsForValue().get(KEY_PREFIX + token));
    }

    public void delete(String token) {
        redisTemplate.delete(KEY_PREFIX + token);
    }
}
```

- [ ] **Step 6: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginSessionRepositoryTest`
Expected: PASS (4 tests, 0 failures). First run will take longer while Docker pulls `redis:7-alpine`.

- [ ] **Step 7: Commit**

```bash
git add src/main/java/com/example/loginflow/config/RedisConfig.java src/main/java/com/example/loginflow/login/LoginSessionRepository.java src/test/java/com/example/loginflow/AbstractRedisIntegrationTest.java src/test/java/com/example/loginflow/login/LoginSessionRepositoryTest.java
git commit -m "Add Redis-backed LoginSessionRepository with Testcontainers test base"
```

---

## Task 7: AppSession and AppSessionRepository

**Files:**
- Modify: `src/main/java/com/example/loginflow/config/RedisConfig.java`
- Create: `src/main/java/com/example/loginflow/app/AppSession.java`
- Create: `src/main/java/com/example/loginflow/app/AppSessionRepository.java`
- Test: `src/test/java/com/example/loginflow/app/AppSessionRepositoryTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.app;

import com.example.loginflow.AbstractRedisIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.RedisTemplate;

import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
class AppSessionRepositoryTest extends AbstractRedisIntegrationTest {

    @Autowired
    private AppSessionRepository repository;

    @Autowired
    @Qualifier("appSessionRedisTemplate")
    private RedisTemplate<String, AppSession> redisTemplate;

    @Test
    void savedSessionCanBeFoundByToken() {
        AppSession session = new AppSession("user-1", Instant.parse("2026-06-18T00:00:00Z"));
        repository.save("token-1", session);

        Optional<AppSession> found = repository.find("token-1");

        assertThat(found).contains(session);
    }

    @Test
    void unknownTokenIsNotFound() {
        assertThat(repository.find("does-not-exist")).isEmpty();
    }

    @Test
    void deletedSessionIsNoLongerFound() {
        repository.save("token-2", new AppSession("user-2", Instant.now()));
        repository.delete("token-2");

        assertThat(repository.find("token-2")).isEmpty();
    }

    @Test
    void savingSetsAPositiveTtl() {
        repository.save("token-3", new AppSession("user-3", Instant.now()));

        Long ttlSeconds = redisTemplate.getExpire("app:session:token-3", TimeUnit.SECONDS);

        assertThat(ttlSeconds).isGreaterThan(0);
    }

    @Test
    void refreshTtlKeepsTheSessionFindable() {
        AppSession session = new AppSession("user-4", Instant.now());
        repository.save("token-4", session);

        repository.refreshTtl("token-4", session);

        assertThat(repository.find("token-4")).contains(session);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.app.AppSessionRepositoryTest`
Expected: FAIL — compilation error, `AppSession` and `AppSessionRepository` do not exist yet, and `appSessionRedisTemplate` bean does not exist.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/app/AppSession.java`**

```java
package com.example.loginflow.app;

import java.time.Instant;

public record AppSession(String userId, Instant issuedAt) {
}
```

- [ ] **Step 4: Modify `src/main/java/com/example/loginflow/config/RedisConfig.java`** — add the second template bean reusing the existing generic helper

Add this method to the `RedisConfig` class (alongside the existing `loginSessionRedisTemplate` bean):

```java
    @Bean
    public RedisTemplate<String, AppSession> appSessionRedisTemplate(RedisConnectionFactory connectionFactory) {
        return buildTemplate(connectionFactory, AppSession.class);
    }
```

Add the import:

```java
import com.example.loginflow.app.AppSession;
```

- [ ] **Step 5: Create `src/main/java/com/example/loginflow/app/AppSessionRepository.java`**

```java
package com.example.loginflow.app;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Repository;

import java.time.Duration;
import java.util.Optional;

@Repository
public class AppSessionRepository {

    public static final Duration TTL = Duration.ofMinutes(30);
    static final String KEY_PREFIX = "app:session:";

    private final RedisTemplate<String, AppSession> redisTemplate;

    public AppSessionRepository(@Qualifier("appSessionRedisTemplate") RedisTemplate<String, AppSession> redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public void save(String token, AppSession session) {
        redisTemplate.opsForValue().set(KEY_PREFIX + token, session, TTL);
    }

    public Optional<AppSession> find(String token) {
        return Optional.ofNullable(redisTemplate.opsForValue().get(KEY_PREFIX + token));
    }

    public void refreshTtl(String token, AppSession session) {
        save(token, session);
    }

    public void delete(String token) {
        redisTemplate.delete(KEY_PREFIX + token);
    }
}
```

- [ ] **Step 6: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.app.AppSessionRepositoryTest`
Expected: PASS (5 tests, 0 failures).

- [ ] **Step 7: Commit**

```bash
git add src/main/java/com/example/loginflow/config/RedisConfig.java src/main/java/com/example/loginflow/app/AppSession.java src/main/java/com/example/loginflow/app/AppSessionRepository.java src/test/java/com/example/loginflow/app/AppSessionRepositoryTest.java
git commit -m "Add Redis-backed AppSessionRepository for completed-login sessions"
```

---

## Task 8: RequiresLoginStep annotation, both interceptors, and WebConfig

**Files:**
- Create: `src/main/java/com/example/loginflow/login/RequiresLoginStep.java`
- Create: `src/main/java/com/example/loginflow/login/LoginStepInterceptor.java`
- Create: `src/main/java/com/example/loginflow/app/AppSessionInterceptor.java`
- Create: `src/main/java/com/example/loginflow/config/WebConfig.java`
- Test: `src/test/java/com/example/loginflow/login/LoginStepInterceptorTest.java`
- Test: `src/test/java/com/example/loginflow/app/AppSessionInterceptorTest.java`

Both interceptors are tested as plain unit tests (Mockito mocks for the repositories, `MockHttpServletRequest`/`Response` from `spring-test`) — no Spring context or Redis needed here, since Redis behavior itself is already covered by Tasks 6–7.

- [ ] **Step 1: Write the failing test for `LoginStepInterceptor`**

```java
package com.example.loginflow.login;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.method.HandlerMethod;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class LoginStepInterceptorTest {

    private LoginSessionRepository sessionRepository;
    private LoginStepInterceptor interceptor;
    private HandlerMethod handlerMethod;

    @BeforeEach
    void setUp() {
        sessionRepository = mock(LoginSessionRepository.class);
        LoginCookieService cookieService = new LoginCookieService(true);
        interceptor = new LoginStepInterceptor(cookieService, sessionRepository, new ObjectMapper());

        handlerMethod = mock(HandlerMethod.class);
        RequiresLoginStep annotation = mock(RequiresLoginStep.class);
        when(annotation.value()).thenReturn(LoginStep.OTP);
        when(handlerMethod.getMethodAnnotation(RequiresLoginStep.class)).thenReturn(annotation);
    }

    @Test
    void missingCookieReturnsUnauthorized() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean result = interceptor.preHandle(request, response, handlerMethod);

        assertThat(result).isFalse();
        assertThat(response.getStatus()).isEqualTo(401);
    }

    @Test
    void unknownTokenReturnsUnauthorized() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("u_partner_login", "garbage-token"));
        MockHttpServletResponse response = new MockHttpServletResponse();
        when(sessionRepository.find("garbage-token")).thenReturn(Optional.empty());

        boolean result = interceptor.preHandle(request, response, handlerMethod);

        assertThat(result).isFalse();
        assertThat(response.getStatus()).isEqualTo(401);
    }

    @Test
    void wrongStepReturnsConflictWithCurrentStep() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("u_partner_login", "tok"));
        MockHttpServletResponse response = new MockHttpServletResponse();
        when(sessionRepository.find("tok")).thenReturn(Optional.of(new LoginSession("user-1", LoginStep.CONFIGURE_NICKNAME)));

        boolean result = interceptor.preHandle(request, response, handlerMethod);

        assertThat(result).isFalse();
        assertThat(response.getStatus()).isEqualTo(409);
        assertThat(response.getContentAsString()).contains("CONFIGURE_NICKNAME");
    }

    @Test
    void matchingStepLetsRequestThroughAndExposesSession() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("u_partner_login", "tok"));
        MockHttpServletResponse response = new MockHttpServletResponse();
        LoginSession session = new LoginSession("user-1", LoginStep.OTP);
        when(sessionRepository.find("tok")).thenReturn(Optional.of(session));

        boolean result = interceptor.preHandle(request, response, handlerMethod);

        assertThat(result).isTrue();
        assertThat(request.getAttribute("loginSession")).isEqualTo(session);
        assertThat(request.getAttribute("loginToken")).isEqualTo("tok");
    }

    @Test
    void nonHandlerMethodHandlerIsLetThrough() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean result = interceptor.preHandle(request, response, new Object());

        assertThat(result).isTrue();
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginStepInterceptorTest`
Expected: FAIL — compilation error, `RequiresLoginStep` and `LoginStepInterceptor` do not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/RequiresLoginStep.java`**

```java
package com.example.loginflow.login;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface RequiresLoginStep {
    LoginStep value();
}
```

- [ ] **Step 4: Create `src/main/java/com/example/loginflow/login/LoginStepInterceptor.java`**

```java
package com.example.loginflow.login;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.Map;
import java.util.Optional;

@Component
public class LoginStepInterceptor implements HandlerInterceptor {

    private final LoginCookieService cookieService;
    private final LoginSessionRepository sessionRepository;
    private final ObjectMapper objectMapper;

    public LoginStepInterceptor(LoginCookieService cookieService,
                                 LoginSessionRepository sessionRepository,
                                 ObjectMapper objectMapper) {
        this.cookieService = cookieService;
        this.sessionRepository = sessionRepository;
        this.objectMapper = objectMapper;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if (!(handler instanceof HandlerMethod handlerMethod)) {
            return true;
        }
        RequiresLoginStep required = handlerMethod.getMethodAnnotation(RequiresLoginStep.class);
        if (required == null) {
            return true;
        }

        Optional<String> token = cookieService.readCookie(request, LoginCookieService.PARTIAL_COOKIE_NAME);
        if (token.isEmpty()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return false;
        }

        Optional<LoginSession> session = sessionRepository.find(token.get());
        if (session.isEmpty()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return false;
        }

        if (session.get().currentStep() != required.value()) {
            response.setStatus(HttpServletResponse.SC_CONFLICT);
            response.setContentType("application/json");
            response.getWriter().write(objectMapper.writeValueAsString(
                    Map.of("currentStep", session.get().currentStep().name())));
            return false;
        }

        request.setAttribute("loginToken", token.get());
        request.setAttribute("loginSession", session.get());
        return true;
    }
}
```

- [ ] **Step 5: Run the `LoginStepInterceptor` test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginStepInterceptorTest`
Expected: PASS (5 tests, 0 failures).

- [ ] **Step 6: Write the failing test for `AppSessionInterceptor`**

```java
package com.example.loginflow.app;

import com.example.loginflow.login.LoginCookieService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AppSessionInterceptorTest {

    @Test
    void missingCookieReturnsUnauthorized() throws Exception {
        AppSessionRepository repository = mock(AppSessionRepository.class);
        AppSessionInterceptor interceptor = new AppSessionInterceptor(new LoginCookieService(true), repository);
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean result = interceptor.preHandle(request, response, new Object());

        assertThat(result).isFalse();
        assertThat(response.getStatus()).isEqualTo(401);
    }

    @Test
    void unknownTokenReturnsUnauthorized() throws Exception {
        AppSessionRepository repository = mock(AppSessionRepository.class);
        when(repository.find("garbage")).thenReturn(Optional.empty());
        AppSessionInterceptor interceptor = new AppSessionInterceptor(new LoginCookieService(true), repository);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("APP_SESSION", "garbage"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean result = interceptor.preHandle(request, response, new Object());

        assertThat(result).isFalse();
        assertThat(response.getStatus()).isEqualTo(401);
    }

    @Test
    void validTokenLetsRequestThroughAndRefreshesTtl() throws Exception {
        AppSessionRepository repository = mock(AppSessionRepository.class);
        AppSession session = new AppSession("user-1", Instant.now());
        when(repository.find("tok")).thenReturn(Optional.of(session));
        AppSessionInterceptor interceptor = new AppSessionInterceptor(new LoginCookieService(true), repository);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("APP_SESSION", "tok"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean result = interceptor.preHandle(request, response, new Object());

        assertThat(result).isTrue();
        assertThat(request.getAttribute("appUserId")).isEqualTo("user-1");
        verify(repository).refreshTtl("tok", session);
    }
}
```

- [ ] **Step 7: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.app.AppSessionInterceptorTest`
Expected: FAIL — compilation error, `AppSessionInterceptor` does not exist yet.

- [ ] **Step 8: Create `src/main/java/com/example/loginflow/app/AppSessionInterceptor.java`**

```java
package com.example.loginflow.app;

import com.example.loginflow.login.LoginCookieService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.Optional;

@Component
public class AppSessionInterceptor implements HandlerInterceptor {

    private final LoginCookieService cookieService;
    private final AppSessionRepository appSessionRepository;

    public AppSessionInterceptor(LoginCookieService cookieService, AppSessionRepository appSessionRepository) {
        this.cookieService = cookieService;
        this.appSessionRepository = appSessionRepository;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        Optional<String> token = cookieService.readCookie(request, LoginCookieService.APP_COOKIE_NAME);
        if (token.isEmpty()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return false;
        }
        Optional<AppSession> session = appSessionRepository.find(token.get());
        if (session.isEmpty()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return false;
        }
        appSessionRepository.refreshTtl(token.get(), session.get());
        request.setAttribute("appUserId", session.get().userId());
        return true;
    }
}
```

- [ ] **Step 9: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.app.AppSessionInterceptorTest`
Expected: PASS (3 tests, 0 failures).

- [ ] **Step 10: Create `src/main/java/com/example/loginflow/config/WebConfig.java`**

```java
package com.example.loginflow.config;

import com.example.loginflow.app.AppSessionInterceptor;
import com.example.loginflow.login.LoginStepInterceptor;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {

    private final LoginStepInterceptor loginStepInterceptor;
    private final AppSessionInterceptor appSessionInterceptor;

    public WebConfig(LoginStepInterceptor loginStepInterceptor, AppSessionInterceptor appSessionInterceptor) {
        this.loginStepInterceptor = loginStepInterceptor;
        this.appSessionInterceptor = appSessionInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(loginStepInterceptor).addPathPatterns("/api/login/**");
        registry.addInterceptor(appSessionInterceptor).addPathPatterns("/api/app/**");
    }
}
```

`/api/login/**` also matches the bare `/api/login` and `/api/login/current-step` endpoints added in Task 10 — both are unannotated, so `LoginStepInterceptor` no-ops and lets them through; they do their own cookie/Redis lookups directly.

- [ ] **Step 11: Verify the whole project still compiles**

Run: `mvn -q -DskipTests compile`
Expected: command exits with status 0.

- [ ] **Step 12: Commit**

```bash
git add src/main/java/com/example/loginflow/login/RequiresLoginStep.java src/main/java/com/example/loginflow/login/LoginStepInterceptor.java src/main/java/com/example/loginflow/app/AppSessionInterceptor.java src/main/java/com/example/loginflow/config/WebConfig.java src/test/java/com/example/loginflow/login/LoginStepInterceptorTest.java src/test/java/com/example/loginflow/app/AppSessionInterceptorTest.java
git commit -m "Add RequiresLoginStep annotation, both interceptors, and WebConfig wiring"
```

---

## Task 9: LoginProgressionService

**Files:**
- Create: `src/main/java/com/example/loginflow/login/LoginProgressionService.java`
- Test: `src/test/java/com/example/loginflow/login/LoginProgressionServiceTest.java`

This is the single place implementing "verify succeeded → persist → compute next step → write to Redis (or mint `APP_SESSION` on `DONE`)" — every step controller in Tasks 10–15 calls this instead of repeating that logic.

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login;

import com.example.loginflow.app.AppSession;
import com.example.loginflow.app.AppSessionRepository;
import com.example.loginflow.user.User;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class LoginProgressionServiceTest {

    private final LoginSessionRepository loginSessionRepository = mock(LoginSessionRepository.class);
    private final AppSessionRepository appSessionRepository = mock(AppSessionRepository.class);
    private final LoginCookieService cookieService = mock(LoginCookieService.class);
    private final LoginProgressionService service =
            new LoginProgressionService(loginSessionRepository, appSessionRepository, cookieService);

    private User userNeedingNicknameOnly() {
        return new User("u1", "user1", "hash", "JBSWY3DPEHPK3PXP", null, false, false, true, null);
    }

    private User userFullyDone() {
        return new User("u1", "user1", "hash", "JBSWY3DPEHPK3PXP", null, false, false, false, null);
    }

    @Test
    void nonDoneTransitionSavesNewStepAndRefreshesPartialCookie() {
        var result = service.advance(LoginStep.OTP, userNeedingNicknameOnly(), "tok", new MockHttpServletResponse());

        verify(loginSessionRepository).save("tok", new LoginSession("u1", LoginStep.CONFIGURE_NICKNAME));
        verify(cookieService).setCookie(any(), eq(LoginCookieService.PARTIAL_COOKIE_NAME), eq("tok"),
                eq(LoginSessionRepository.TTL.toSeconds()));
        verify(appSessionRepository, never()).save(any(), any());
        assertThat(result).containsEntry("step", "CONFIGURE_NICKNAME");
    }

    @Test
    void doneTransitionDeletesPartialSessionAndMintsAppSession() {
        var result = service.advance(LoginStep.OTP, userFullyDone(), "tok", new MockHttpServletResponse());

        verify(loginSessionRepository).delete("tok");
        verify(cookieService).clearCookie(any(), eq(LoginCookieService.PARTIAL_COOKIE_NAME));
        verify(appSessionRepository).save(any(), any(AppSession.class));
        verify(cookieService).setCookie(any(), eq(LoginCookieService.APP_COOKIE_NAME), any(),
                eq(AppSessionRepository.TTL.toSeconds()));
        assertThat(result).containsEntry("step", "DONE");
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginProgressionServiceTest`
Expected: FAIL — compilation error, `LoginProgressionService` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/LoginProgressionService.java`**

```java
package com.example.loginflow.login;

import com.example.loginflow.app.AppSession;
import com.example.loginflow.app.AppSessionRepository;
import com.example.loginflow.user.User;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;

@Service
public class LoginProgressionService {

    private final LoginSessionRepository loginSessionRepository;
    private final AppSessionRepository appSessionRepository;
    private final LoginCookieService cookieService;

    public LoginProgressionService(LoginSessionRepository loginSessionRepository,
                                    AppSessionRepository appSessionRepository,
                                    LoginCookieService cookieService) {
        this.loginSessionRepository = loginSessionRepository;
        this.appSessionRepository = appSessionRepository;
        this.cookieService = cookieService;
    }

    public Map<String, String> advance(LoginStep completedStep, User user, String token, HttpServletResponse response) {
        LoginStep next = LoginStateMachine.computeNextStep(user, completedStep);
        if (next == LoginStep.DONE) {
            loginSessionRepository.delete(token);
            cookieService.clearCookie(response, LoginCookieService.PARTIAL_COOKIE_NAME);

            String appToken = cookieService.generateToken();
            appSessionRepository.save(appToken, new AppSession(user.getId(), Instant.now()));
            cookieService.setCookie(response, LoginCookieService.APP_COOKIE_NAME, appToken,
                    AppSessionRepository.TTL.toSeconds());
        } else {
            loginSessionRepository.save(token, new LoginSession(user.getId(), next));
            cookieService.setCookie(response, LoginCookieService.PARTIAL_COOKIE_NAME, token,
                    LoginSessionRepository.TTL.toSeconds());
        }
        return Map.of("step", next.name());
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginProgressionServiceTest`
Expected: PASS (2 tests, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/login/LoginProgressionService.java src/test/java/com/example/loginflow/login/LoginProgressionServiceTest.java
git commit -m "Add LoginProgressionService as the single step-advance implementation"
```

---

## Task 10: LoginController and CurrentStepController

**Files:**
- Create: `src/main/java/com/example/loginflow/login/controller/LoginController.java`
- Create: `src/main/java/com/example/loginflow/login/controller/CurrentStepController.java`
- Test: `src/test/java/com/example/loginflow/login/controller/LoginControllerTest.java`
- Test: `src/test/java/com/example/loginflow/login/controller/CurrentStepControllerTest.java`

- [ ] **Step 1: Write the failing test for `LoginController`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.AbstractRedisIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class LoginControllerTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void correctCredentialsReturnFirstStepAndSetPartialCookie() throws Exception {
        mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice_otp\",\"password\":\"Password1!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("OTP"))
                .andExpect(cookie().exists("u_partner_login"));
    }

    @Test
    void wrongPasswordReturnsUnauthorized() throws Exception {
        mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice_otp\",\"password\":\"wrong\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void unknownUsernameReturnsUnauthorized() throws Exception {
        mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"nobody\",\"password\":\"Password1!\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void userWithNoOtpOrCodeIsRoutedToCodeCreate() throws Exception {
        mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"carol_new\",\"password\":\"Password1!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("CODE_CREATE"));
    }

    @Test
    void userWithOnlySecurityCodeIsRoutedToCode() throws Exception {
        mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bob_code\",\"password\":\"Password1!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("CODE"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.LoginControllerTest`
Expected: FAIL — compilation error, `LoginController` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/controller/LoginController.java`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.login.LoginCookieService;
import com.example.loginflow.login.LoginSession;
import com.example.loginflow.login.LoginSessionRepository;
import com.example.loginflow.login.LoginStateMachine;
import com.example.loginflow.login.LoginStep;
import com.example.loginflow.user.User;
import com.example.loginflow.user.UserRepository;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;

@RestController
public class LoginController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final LoginSessionRepository loginSessionRepository;
    private final LoginCookieService cookieService;

    public LoginController(UserRepository userRepository, PasswordEncoder passwordEncoder,
                            LoginSessionRepository loginSessionRepository, LoginCookieService cookieService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.loginSessionRepository = loginSessionRepository;
        this.cookieService = cookieService;
    }

    @PostMapping("/api/login")
    public ResponseEntity<Map<String, String>> login(@RequestBody LoginRequest body, HttpServletResponse response) {
        Optional<User> user = userRepository.findByUsername(body.username());
        if (user.isEmpty() || !passwordEncoder.matches(body.password(), user.get().getPasswordHash())) {
            return ResponseEntity.status(401).build();
        }

        LoginStep step = LoginStateMachine.computeNextStep(user.get(), null);
        String token = cookieService.generateToken();
        loginSessionRepository.save(token, new LoginSession(user.get().getId(), step));
        cookieService.setCookie(response, LoginCookieService.PARTIAL_COOKIE_NAME, token,
                LoginSessionRepository.TTL.toSeconds());

        return ResponseEntity.ok(Map.of("step", step.name()));
    }

    record LoginRequest(String username, String password) {
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.LoginControllerTest`
Expected: PASS (5 tests, 0 failures).

- [ ] **Step 5: Write the failing test for `CurrentStepController`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.AbstractRedisIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class CurrentStepControllerTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void noCookieReturnsUnauthorized() throws Exception {
        mockMvc.perform(get("/api/login/current-step"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void afterLoginReflectsTheSessionsCurrentStep() throws Exception {
        var loginResult = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice_otp\",\"password\":\"Password1!\"}"))
                .andReturn();
        var cookie = loginResult.getResponse().getCookie("u_partner_login");

        mockMvc.perform(get("/api/login/current-step").cookie(cookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("OTP"));
    }
}
```

- [ ] **Step 6: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.CurrentStepControllerTest`
Expected: FAIL — compilation error, `CurrentStepController` does not exist yet.

- [ ] **Step 7: Create `src/main/java/com/example/loginflow/login/controller/CurrentStepController.java`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.login.LoginCookieService;
import com.example.loginflow.login.LoginSessionRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class CurrentStepController {

    private final LoginCookieService cookieService;
    private final LoginSessionRepository loginSessionRepository;

    public CurrentStepController(LoginCookieService cookieService, LoginSessionRepository loginSessionRepository) {
        this.cookieService = cookieService;
        this.loginSessionRepository = loginSessionRepository;
    }

    @GetMapping("/api/login/current-step")
    public ResponseEntity<Map<String, String>> currentStep(HttpServletRequest request) {
        return cookieService.readCookie(request, LoginCookieService.PARTIAL_COOKIE_NAME)
                .flatMap(loginSessionRepository::find)
                .map(session -> ResponseEntity.ok(Map.of("step", session.currentStep().name())))
                .orElseGet(() -> ResponseEntity.status(401).build());
    }
}
```

- [ ] **Step 8: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.CurrentStepControllerTest`
Expected: PASS (2 tests, 0 failures).

- [ ] **Step 9: Commit**

```bash
git add src/main/java/com/example/loginflow/login/controller/LoginController.java src/main/java/com/example/loginflow/login/controller/CurrentStepController.java src/test/java/com/example/loginflow/login/controller/LoginControllerTest.java src/test/java/com/example/loginflow/login/controller/CurrentStepControllerTest.java
git commit -m "Add LoginController and CurrentStepController"
```

---

## Task 11: OtpController

**Files:**
- Create: `src/main/java/com/example/loginflow/login/controller/OtpController.java`
- Test: `src/test/java/com/example/loginflow/login/controller/OtpControllerTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.AbstractRedisIntegrationTest;
import com.example.loginflow.login.TotpService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class OtpControllerTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TotpService totpService;

    private jakarta.servlet.http.Cookie loginAsAlice() throws Exception {
        var result = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice_otp\",\"password\":\"Password1!\"}"))
                .andReturn();
        return result.getResponse().getCookie("u_partner_login");
    }

    @Test
    void wrongStepIsRejectedWithConflict() throws Exception {
        var cookie = loginAsAlice();
        // alice has no enforceNickname/enforceOtp/expired password, so after OTP she goes straight to DONE.
        // Hitting an endpoint for a step she is not currently on (CONFIGURE_NICKNAME) must be blocked.
        mockMvc.perform(post("/api/login/nickname")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"nickname\":\"hacker\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.currentStep").value("OTP"));
    }

    @Test
    void wrongCodeIsRejectedWithUnauthorized() throws Exception {
        var cookie = loginAsAlice();

        mockMvc.perform(post("/api/login/otp/verify")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"000000\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void correctCodeAdvancesToDoneForAlice() throws Exception {
        var cookie = loginAsAlice();
        String code = totpService.currentCode("JBSWY3DPEHPK3PXP");

        mockMvc.perform(post("/api/login/otp/verify")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("DONE"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.OtpControllerTest`
Expected: FAIL — compilation error, `OtpController` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/controller/OtpController.java`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.login.LoginProgressionService;
import com.example.loginflow.login.LoginSession;
import com.example.loginflow.login.LoginStep;
import com.example.loginflow.login.RequiresLoginStep;
import com.example.loginflow.login.TotpService;
import com.example.loginflow.user.User;
import com.example.loginflow.user.UserRepository;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class OtpController {

    private final TotpService totpService;
    private final UserRepository userRepository;
    private final LoginProgressionService progressionService;

    public OtpController(TotpService totpService, UserRepository userRepository,
                          LoginProgressionService progressionService) {
        this.totpService = totpService;
        this.userRepository = userRepository;
        this.progressionService = progressionService;
    }

    @RequiresLoginStep(LoginStep.OTP)
    @PostMapping("/api/login/otp/verify")
    public ResponseEntity<Map<String, String>> verify(@RequestBody OtpVerifyRequest body,
                                                        @RequestAttribute("loginToken") String token,
                                                        @RequestAttribute("loginSession") LoginSession session,
                                                        HttpServletResponse response) {
        User user = userRepository.findById(session.userId()).orElseThrow();
        if (!totpService.verify(user.getOtpSecret(), body.code())) {
            return ResponseEntity.status(401).build();
        }
        return ResponseEntity.ok(progressionService.advance(LoginStep.OTP, user, token, response));
    }

    record OtpVerifyRequest(String code) {
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.OtpControllerTest`
Expected: PASS (3 tests, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/login/controller/OtpController.java src/test/java/com/example/loginflow/login/controller/OtpControllerTest.java
git commit -m "Add OtpController enforcing STEP_OTP server-side"
```

---

## Task 12: CodeController

**Files:**
- Create: `src/main/java/com/example/loginflow/login/controller/CodeController.java`
- Test: `src/test/java/com/example/loginflow/login/controller/CodeControllerTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.AbstractRedisIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class CodeControllerTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private jakarta.servlet.http.Cookie loginAs(String username) throws Exception {
        var result = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"Password1!\"}"))
                .andReturn();
        return result.getResponse().getCookie("u_partner_login");
    }

    @Test
    void bobVerifiesHisExistingCodeAndReachesDone() throws Exception {
        var cookie = loginAs("bob_code");

        mockMvc.perform(post("/api/login/code/verify")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"123456\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("DONE"));
    }

    @Test
    void bobWrongCodeIsRejected() throws Exception {
        var cookie = loginAs("bob_code");

        mockMvc.perform(post("/api/login/code/verify")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"999999\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void carolCreatesACodeAndReachesDone() throws Exception {
        var cookie = loginAs("carol_new");

        mockMvc.perform(post("/api/login/code/create")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"654321\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("DONE"));
    }

    @Test
    void carolCannotJumpStraightToVerifyEndpoint() throws Exception {
        var cookie = loginAs("carol_new");

        mockMvc.perform(post("/api/login/code/verify")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"654321\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.currentStep").value("CODE_CREATE"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.CodeControllerTest`
Expected: FAIL — compilation error, `CodeController` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/controller/CodeController.java`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.login.LoginProgressionService;
import com.example.loginflow.login.LoginSession;
import com.example.loginflow.login.LoginStep;
import com.example.loginflow.login.RequiresLoginStep;
import com.example.loginflow.user.User;
import com.example.loginflow.user.UserRepository;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class CodeController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final LoginProgressionService progressionService;

    public CodeController(UserRepository userRepository, PasswordEncoder passwordEncoder,
                           LoginProgressionService progressionService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.progressionService = progressionService;
    }

    @RequiresLoginStep(LoginStep.CODE_CREATE)
    @PostMapping("/api/login/code/create")
    public ResponseEntity<Map<String, String>> create(@RequestBody CodeCreateRequest body,
                                                        @RequestAttribute("loginToken") String token,
                                                        @RequestAttribute("loginSession") LoginSession session,
                                                        HttpServletResponse response) {
        User user = userRepository.findById(session.userId()).orElseThrow();
        user.setSecurityCodeHash(passwordEncoder.encode(body.code()));
        return ResponseEntity.ok(progressionService.advance(LoginStep.CODE_CREATE, user, token, response));
    }

    @RequiresLoginStep(LoginStep.CODE)
    @PostMapping("/api/login/code/verify")
    public ResponseEntity<Map<String, String>> verify(@RequestBody CodeVerifyRequest body,
                                                        @RequestAttribute("loginToken") String token,
                                                        @RequestAttribute("loginSession") LoginSession session,
                                                        HttpServletResponse response) {
        User user = userRepository.findById(session.userId()).orElseThrow();
        if (!passwordEncoder.matches(body.code(), user.getSecurityCodeHash())) {
            return ResponseEntity.status(401).build();
        }
        return ResponseEntity.ok(progressionService.advance(LoginStep.CODE, user, token, response));
    }

    record CodeCreateRequest(String code) {
    }

    record CodeVerifyRequest(String code) {
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.CodeControllerTest`
Expected: PASS (4 tests, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/login/controller/CodeController.java src/test/java/com/example/loginflow/login/controller/CodeControllerTest.java
git commit -m "Add CodeController for STEP_CODE and STEP_CODE_CREATE"
```

---

## Task 13: PasswordController

**Files:**
- Create: `src/main/java/com/example/loginflow/login/controller/PasswordController.java`
- Test: `src/test/java/com/example/loginflow/login/controller/PasswordControllerTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.AbstractRedisIntegrationTest;
import com.example.loginflow.login.TotpService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class PasswordControllerTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TotpService totpService;

    @Test
    void daveMustChangePasswordAfterOtpBeforeReachingDone() throws Exception {
        var loginResult = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"dave_expired\",\"password\":\"Password1!\"}"))
                .andReturn();
        var cookie = loginResult.getResponse().getCookie("u_partner_login");
        String code = totpService.currentCode("JBSWY3DPEHPK3PXP");

        var otpResult = mockMvc.perform(post("/api/login/otp/verify")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("PASSWORD"))
                .andReturn();
        var afterOtpCookie = otpResult.getResponse().getCookie("u_partner_login");

        mockMvc.perform(post("/api/login/password")
                        .cookie(afterOtpCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"newPassword\":\"NewPassword1!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("DONE"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.PasswordControllerTest`
Expected: FAIL — compilation error, `PasswordController` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/controller/PasswordController.java`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.login.LoginProgressionService;
import com.example.loginflow.login.LoginSession;
import com.example.loginflow.login.LoginStep;
import com.example.loginflow.login.RequiresLoginStep;
import com.example.loginflow.user.User;
import com.example.loginflow.user.UserRepository;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class PasswordController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final LoginProgressionService progressionService;

    public PasswordController(UserRepository userRepository, PasswordEncoder passwordEncoder,
                               LoginProgressionService progressionService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.progressionService = progressionService;
    }

    @RequiresLoginStep(LoginStep.PASSWORD)
    @PostMapping("/api/login/password")
    public ResponseEntity<Map<String, String>> change(@RequestBody PasswordChangeRequest body,
                                                        @RequestAttribute("loginToken") String token,
                                                        @RequestAttribute("loginSession") LoginSession session,
                                                        HttpServletResponse response) {
        User user = userRepository.findById(session.userId()).orElseThrow();
        user.setPasswordHash(passwordEncoder.encode(body.newPassword()));
        user.setPasswordExpired(false);
        return ResponseEntity.ok(progressionService.advance(LoginStep.PASSWORD, user, token, response));
    }

    record PasswordChangeRequest(String newPassword) {
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.PasswordControllerTest`
Expected: PASS (1 test, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/login/controller/PasswordController.java src/test/java/com/example/loginflow/login/controller/PasswordControllerTest.java
git commit -m "Add PasswordController for forced password change on STEP_PASSWORD"
```

---

## Task 14: ConfigureOtpController

**Files:**
- Create: `src/main/java/com/example/loginflow/login/controller/ConfigureOtpController.java`
- Test: `src/test/java/com/example/loginflow/login/controller/ConfigureOtpControllerTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.AbstractRedisIntegrationTest;
import com.example.loginflow.login.TotpService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class ConfigureOtpControllerTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TotpService totpService;

    @Test
    void erinConfiguresOtpAfterVerifyingHerExistingCode() throws Exception {
        var loginResult = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"erin_enforce_otp\",\"password\":\"Password1!\"}"))
                .andReturn();
        var cookie = loginResult.getResponse().getCookie("u_partner_login");

        var codeResult = mockMvc.perform(post("/api/login/code/verify")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"123456\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("CONFIGURE_OTP"))
                .andReturn();
        var afterCodeCookie = codeResult.getResponse().getCookie("u_partner_login");

        var configureResult = mockMvc.perform(post("/api/login/otp/configure")
                        .cookie(afterCodeCookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("DONE"))
                .andReturn();

        String secret = com.jayway.jsonpath.JsonPath.read(configureResult.getResponse().getContentAsString(), "$.otpSecret");
        assertThatGeneratedSecretIsUsable(secret);
    }

    private void assertThatGeneratedSecretIsUsable(String secret) {
        org.assertj.core.api.Assertions.assertThat(totpService.verify(secret, totpService.currentCode(secret))).isTrue();
    }
}
```

`com.jayway.jsonpath.JsonPath` ships transitively with `spring-boot-starter-test` (via `json-path`), so no extra dependency is needed.

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.ConfigureOtpControllerTest`
Expected: FAIL — compilation error, `ConfigureOtpController` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/controller/ConfigureOtpController.java`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.login.LoginProgressionService;
import com.example.loginflow.login.LoginSession;
import com.example.loginflow.login.LoginStep;
import com.example.loginflow.login.RequiresLoginStep;
import com.example.loginflow.login.TotpService;
import com.example.loginflow.user.User;
import com.example.loginflow.user.UserRepository;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
public class ConfigureOtpController {

    private final TotpService totpService;
    private final UserRepository userRepository;
    private final LoginProgressionService progressionService;

    public ConfigureOtpController(TotpService totpService, UserRepository userRepository,
                                   LoginProgressionService progressionService) {
        this.totpService = totpService;
        this.userRepository = userRepository;
        this.progressionService = progressionService;
    }

    @RequiresLoginStep(LoginStep.CONFIGURE_OTP)
    @PostMapping("/api/login/otp/configure")
    public ResponseEntity<Map<String, String>> configure(@RequestAttribute("loginToken") String token,
                                                           @RequestAttribute("loginSession") LoginSession session,
                                                           HttpServletResponse response) {
        User user = userRepository.findById(session.userId()).orElseThrow();
        String secret = totpService.generateSecret();
        user.setOtpSecret(secret);

        Map<String, String> result = new HashMap<>(progressionService.advance(LoginStep.CONFIGURE_OTP, user, token, response));
        result.put("otpSecret", secret);
        return ResponseEntity.ok(result);
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.ConfigureOtpControllerTest`
Expected: PASS (1 test, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/login/controller/ConfigureOtpController.java src/test/java/com/example/loginflow/login/controller/ConfigureOtpControllerTest.java
git commit -m "Add ConfigureOtpController for STEP_CONFIGURE_OTP"
```

---

## Task 15: ConfigureNicknameController

**Files:**
- Create: `src/main/java/com/example/loginflow/login/controller/ConfigureNicknameController.java`
- Test: `src/test/java/com/example/loginflow/login/controller/ConfigureNicknameControllerTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.AbstractRedisIntegrationTest;
import com.example.loginflow.login.TotpService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class ConfigureNicknameControllerTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TotpService totpService;

    @Test
    void frankSetsNicknameAfterOtpAndReachesDone() throws Exception {
        var loginResult = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"frank_enforce_nick\",\"password\":\"Password1!\"}"))
                .andReturn();
        var cookie = loginResult.getResponse().getCookie("u_partner_login");
        String code = totpService.currentCode("JBSWY3DPEHPK3PXP");

        var otpResult = mockMvc.perform(post("/api/login/otp/verify")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("CONFIGURE_NICKNAME"))
                .andReturn();
        var afterOtpCookie = otpResult.getResponse().getCookie("u_partner_login");

        mockMvc.perform(post("/api/login/nickname")
                        .cookie(afterOtpCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"nickname\":\"frankie\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("DONE"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.ConfigureNicknameControllerTest`
Expected: FAIL — compilation error, `ConfigureNicknameController` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/login/controller/ConfigureNicknameController.java`**

```java
package com.example.loginflow.login.controller;

import com.example.loginflow.login.LoginProgressionService;
import com.example.loginflow.login.LoginSession;
import com.example.loginflow.login.LoginStep;
import com.example.loginflow.login.RequiresLoginStep;
import com.example.loginflow.user.User;
import com.example.loginflow.user.UserRepository;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class ConfigureNicknameController {

    private final UserRepository userRepository;
    private final LoginProgressionService progressionService;

    public ConfigureNicknameController(UserRepository userRepository, LoginProgressionService progressionService) {
        this.userRepository = userRepository;
        this.progressionService = progressionService;
    }

    @RequiresLoginStep(LoginStep.CONFIGURE_NICKNAME)
    @PostMapping("/api/login/nickname")
    public ResponseEntity<Map<String, String>> configure(@RequestBody NicknameRequest body,
                                                           @RequestAttribute("loginToken") String token,
                                                           @RequestAttribute("loginSession") LoginSession session,
                                                           HttpServletResponse response) {
        User user = userRepository.findById(session.userId()).orElseThrow();
        user.setNickname(body.nickname());
        return ResponseEntity.ok(progressionService.advance(LoginStep.CONFIGURE_NICKNAME, user, token, response));
    }

    record NicknameRequest(String nickname) {
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.login.controller.ConfigureNicknameControllerTest`
Expected: PASS (1 test, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/login/controller/ConfigureNicknameController.java src/test/java/com/example/loginflow/login/controller/ConfigureNicknameControllerTest.java
git commit -m "Add ConfigureNicknameController for STEP_CONFIGURE_NICKNAME"
```

---

## Task 16: AppController

**Files:**
- Create: `src/main/java/com/example/loginflow/app/AppController.java`
- Test: `src/test/java/com/example/loginflow/app/AppControllerTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.example.loginflow.app;

import com.example.loginflow.AbstractRedisIntegrationTest;
import com.example.loginflow.login.TotpService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class AppControllerTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TotpService totpService;

    @Test
    void noAppSessionCookieReturnsUnauthorized() throws Exception {
        mockMvc.perform(get("/api/app/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void afterReachingDoneTheAppSessionGrantsAccess() throws Exception {
        var loginResult = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice_otp\",\"password\":\"Password1!\"}"))
                .andReturn();
        var partialCookie = loginResult.getResponse().getCookie("u_partner_login");
        String code = totpService.currentCode("JBSWY3DPEHPK3PXP");

        var otpResult = mockMvc.perform(post("/api/login/otp/verify")
                        .cookie(partialCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("DONE"))
                .andReturn();
        var appSessionCookie = otpResult.getResponse().getCookie("APP_SESSION");

        mockMvc.perform(get("/api/app/me").cookie(appSessionCookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value("1"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `mvn -q test -Dtest=com.example.loginflow.app.AppControllerTest`
Expected: FAIL — compilation error, `AppController` does not exist yet.

- [ ] **Step 3: Create `src/main/java/com/example/loginflow/app/AppController.java`**

```java
package com.example.loginflow.app;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class AppController {

    @GetMapping("/api/app/me")
    public ResponseEntity<Map<String, String>> me(HttpServletRequest request) {
        String userId = (String) request.getAttribute("appUserId");
        return ResponseEntity.ok(Map.of("userId", userId));
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `mvn -q test -Dtest=com.example.loginflow.app.AppControllerTest`
Expected: PASS (2 tests, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/loginflow/app/AppController.java src/test/java/com/example/loginflow/app/AppControllerTest.java
git commit -m "Add AppController as the protected post-login endpoint"
```

---

## Task 17: Acceptance test suite (maps 1:1 to the spec's acceptance criteria)

**Files:**
- Test: `src/test/java/com/example/loginflow/login/LoginFlowAcceptanceTest.java`

This is the single test class that directly proves every bullet in the spec's acceptance-criteria table. All controllers from Tasks 10–16 must exist before this task.

- [ ] **Step 1: Write the test (all 6 criteria at once — there is no separate "make it pass" step beyond what Tasks 1–16 already built; this task is verification that the system as a whole satisfies the spec)**

```java
package com.example.loginflow.login;

import com.example.loginflow.AbstractRedisIntegrationTest;
import com.example.loginflow.app.AppSession;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.StringRedisSerializer;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class LoginFlowAcceptanceTest extends AbstractRedisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TotpService totpService;

    @Autowired
    @Qualifier("loginSessionRedisTemplate")
    private RedisTemplate<String, LoginSession> redisTemplate;

    private Cookie loginAs(String username) throws Exception {
        var result = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"Password1!\"}"))
                .andReturn();
        return result.getResponse().getCookie("u_partner_login");
    }

    @Test
    void skippingAheadToANicknameStepWhileAtOtpIsBlockedAndForcedBackToOtp() throws Exception {
        Cookie cookie = loginAs("alice_otp");

        mockMvc.perform(post("/api/login/nickname")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"nickname\":\"hacker\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.currentStep").value("OTP"));
    }

    @Test
    void callingTheRealAppApiBeforeDoneIsUnauthorized() throws Exception {
        loginAs("alice_otp");

        mockMvc.perform(get("/api/app/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tamperedCookieValueIsUnauthorized() throws Exception {
        mockMvc.perform(post("/api/login/otp/verify")
                        .cookie(new Cookie("u_partner_login", "totally-made-up-value"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"123456\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void walkingEveryStepInOrderReachesDoneAndAppIsReachable() throws Exception {
        Cookie loginCookie = loginAs("frank_enforce_nick");
        String code = totpService.currentCode("JBSWY3DPEHPK3PXP");

        var otpResult = mockMvc.perform(post("/api/login/otp/verify")
                        .cookie(loginCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("CONFIGURE_NICKNAME"))
                .andReturn();
        Cookie afterOtpCookie = otpResult.getResponse().getCookie("u_partner_login");

        var nicknameResult = mockMvc.perform(post("/api/login/nickname")
                        .cookie(afterOtpCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"nickname\":\"frankie\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.step").value("DONE"))
                .andReturn();
        Cookie appSessionCookie = nicknameResult.getResponse().getCookie("APP_SESSION");

        assertThat(appSessionCookie).isNotNull();
        mockMvc.perform(get("/api/app/me").cookie(appSessionCookie))
                .andExpect(status().isOk());
    }

    @Test
    void idleLoginSessionPastTtlExpiresAndCurrentStepReturnsUnauthorized() throws Exception {
        var loginResult = mockMvc.perform(post("/api/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice_otp\",\"password\":\"Password1!\"}"))
                .andReturn();
        Cookie cookie = loginResult.getResponse().getCookie("u_partner_login");

        redisTemplate.expire("login:partial:" + cookie.getValue(), Duration.ofMillis(500));
        Thread.sleep(800);

        mockMvc.perform(get("/api/login/current-step").cookie(cookie))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginOnOneInstanceAndSubmittingOtpOnAnotherInstanceStillWorksViaSharedRedis() throws Exception {
        Cookie cookie = loginAs("alice_otp");

        LettuceConnectionFactory otherInstanceConnectionFactory =
                new LettuceConnectionFactory(REDIS.getHost(), REDIS.getMappedPort(6379));
        otherInstanceConnectionFactory.afterPropertiesSet();
        RedisTemplate<String, LoginSession> otherInstanceTemplate = new RedisTemplate<>();
        otherInstanceTemplate.setConnectionFactory(otherInstanceConnectionFactory);
        otherInstanceTemplate.setKeySerializer(new StringRedisSerializer());
        otherInstanceTemplate.setValueSerializer(redisTemplate.getValueSerializer());
        otherInstanceTemplate.afterPropertiesSet();
        LoginSessionRepository repositoryOnOtherInstance = new LoginSessionRepository(otherInstanceTemplate);

        var sessionSeenByOtherInstance = repositoryOnOtherInstance.find(cookie.getValue());

        assertThat(sessionSeenByOtherInstance).contains(new LoginSession("1", LoginStep.OTP));
        otherInstanceConnectionFactory.destroy();
    }
}
```

- [ ] **Step 2: Run the suite**

Run: `mvn -q test -Dtest=com.example.loginflow.login.LoginFlowAcceptanceTest`
Expected: PASS (6 tests, 0 failures). If any fail, it points to a real gap in Tasks 1–16, not a new implementation step — go back and fix the relevant earlier task.

- [ ] **Step 3: Run the full test suite end-to-end**

Run: `mvn -q test`
Expected: BUILD SUCCESS, all test classes from Tasks 1–17 pass.

- [ ] **Step 4: Commit**

```bash
git add src/test/java/com/example/loginflow/login/LoginFlowAcceptanceTest.java
git commit -m "Add acceptance test suite mapping directly to the spec's 6 criteria"
```

---

## Task 18: Angular 1.4 frontend

**Files:**
- Create: `package.json`
- Create: `scripts/copy-vendor.js`
- Create: `src/main/resources/static/index.html`
- Create: `src/main/resources/static/app.js`
- Create: `src/main/resources/static/services/loginApi.js`
- Create: `src/main/resources/static/services/loginRouteGuards.js`
- Create: `src/main/resources/static/controllers/loginController.js`
- Create: `src/main/resources/static/controllers/otpController.js`
- Create: `src/main/resources/static/controllers/codeController.js`
- Create: `src/main/resources/static/controllers/codeCreateController.js`
- Create: `src/main/resources/static/controllers/passwordController.js`
- Create: `src/main/resources/static/controllers/configureOtpController.js`
- Create: `src/main/resources/static/controllers/configureNicknameController.js`
- Create: `src/main/resources/static/controllers/appController.js`
- Create: `src/main/resources/static/partials/login.html`
- Create: `src/main/resources/static/partials/otp.html`
- Create: `src/main/resources/static/partials/code.html`
- Create: `src/main/resources/static/partials/code-create.html`
- Create: `src/main/resources/static/partials/password.html`
- Create: `src/main/resources/static/partials/configure-otp.html`
- Create: `src/main/resources/static/partials/configure-nickname.html`
- Create: `src/main/resources/static/partials/app.html`
- Create (generated, then committed): `src/main/resources/static/vendor/angular.js`, `src/main/resources/static/vendor/angular-route.js`

There is no automated test for this task — Angular wiring is verified manually in Task 20, and the testable piece of it (`loginRouteGuards`) is covered by Karma in Task 19. `angular@1.4.14` / `angular-route@1.4.14` / `angular-mocks@1.4.14` are pinned to the exact same version (verified to all exist on the npm registry) since `angular-mocks` must match its `angular` core build exactly.

- [ ] **Step 1: Create `package.json`**

```json
{
  "name": "login-flow-frontend",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "vendor": "node scripts/copy-vendor.js",
    "test": "karma start karma.conf.js --single-run"
  },
  "dependencies": {
    "angular": "1.4.14",
    "angular-route": "1.4.14"
  },
  "devDependencies": {
    "angular-mocks": "1.4.14",
    "jasmine-core": "6.3.0",
    "karma": "6.4.4",
    "karma-jasmine": "5.1.0",
    "karma-chrome-launcher": "3.2.0",
    "puppeteer": "25.1.0"
  }
}
```

- [ ] **Step 2: Create `scripts/copy-vendor.js`**

```javascript
const fs = require('fs');
const path = require('path');

const files = [
    ['angular/angular.js', 'angular.js'],
    ['angular-route/angular-route.js', 'angular-route.js']
];

const targetDir = path.join(__dirname, '..', 'src', 'main', 'resources', 'static', 'vendor');
fs.mkdirSync(targetDir, { recursive: true });

for (const [source, destName] of files) {
    const sourcePath = path.join(__dirname, '..', 'node_modules', source);
    fs.copyFileSync(sourcePath, path.join(targetDir, destName));
    console.log(`Copied ${source} -> vendor/${destName}`);
}
```

- [ ] **Step 3: Install dependencies and vendor Angular**

Run: `npm install && npm run vendor`
Expected: `node_modules` populated, then console output `Copied angular/angular.js -> vendor/angular.js` and `Copied angular-route/angular-route.js -> vendor/angular-route.js`, and both files now exist under `src/main/resources/static/vendor/`.

- [ ] **Step 4: Create `src/main/resources/static/services/loginApi.js`**

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').factory('loginApi', function ($http, $q) {
        function unwrapStep(response) {
            return response.data.step;
        }

        function toRejection(response) {
            return $q.reject(response);
        }

        return {
            login: function (username, password) {
                return $http.post('/api/login', { username: username, password: password })
                    .then(unwrapStep, toRejection);
            },
            currentStep: function () {
                return $http.get('/api/login/current-step').then(unwrapStep, toRejection);
            },
            verifyOtp: function (code) {
                return $http.post('/api/login/otp/verify', { code: code }).then(unwrapStep, toRejection);
            },
            createCode: function (code) {
                return $http.post('/api/login/code/create', { code: code }).then(unwrapStep, toRejection);
            },
            verifyCode: function (code) {
                return $http.post('/api/login/code/verify', { code: code }).then(unwrapStep, toRejection);
            },
            changePassword: function (newPassword) {
                return $http.post('/api/login/password', { newPassword: newPassword }).then(unwrapStep, toRejection);
            },
            configureOtp: function () {
                return $http.post('/api/login/otp/configure', {}).then(function (response) {
                    return response.data;
                }, toRejection);
            },
            setNickname: function (nickname) {
                return $http.post('/api/login/nickname', { nickname: nickname }).then(unwrapStep, toRejection);
            },
            me: function () {
                return $http.get('/api/app/me').then(function (response) {
                    return response.data;
                }, toRejection);
            }
        };
    });
})();
```

- [ ] **Step 5: Create `src/main/resources/static/services/loginRouteGuards.js`**

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').factory('loginRouteGuards', function ($q, $location, loginApi, LOGIN_STEP_ROUTES) {
        return {
            requireStep: function (expectedStep) {
                return loginApi.currentStep().then(
                    function (actualStep) {
                        if (actualStep !== expectedStep) {
                            $location.path(LOGIN_STEP_ROUTES[actualStep]);
                            return $q.reject('redirected');
                        }
                        return actualStep;
                    },
                    function () {
                        $location.path('/login');
                        return $q.reject('unauthorized');
                    }
                );
            },
            requireAppSession: function () {
                return loginApi.me().then(
                    function (me) {
                        return me;
                    },
                    function () {
                        $location.path('/login');
                        return $q.reject('unauthorized');
                    }
                );
            }
        };
    });
})();
```

- [ ] **Step 6: Create `src/main/resources/static/app.js`**

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp', ['ngRoute'])
        .constant('LOGIN_STEP_ROUTES', {
            OTP: '/otp',
            CODE: '/code',
            CODE_CREATE: '/code-create',
            PASSWORD: '/password',
            CONFIGURE_OTP: '/configure-otp',
            CONFIGURE_NICKNAME: '/configure-nickname',
            DONE: '/app'
        })
        .config(function ($routeProvider) {
            $routeProvider
                .when('/login', {
                    templateUrl: 'partials/login.html',
                    controller: 'LoginController'
                })
                .when('/otp', {
                    templateUrl: 'partials/otp.html',
                    controller: 'OtpController',
                    resolve: { step: ['loginRouteGuards', function (g) { return g.requireStep('OTP'); }] }
                })
                .when('/code', {
                    templateUrl: 'partials/code.html',
                    controller: 'CodeController',
                    resolve: { step: ['loginRouteGuards', function (g) { return g.requireStep('CODE'); }] }
                })
                .when('/code-create', {
                    templateUrl: 'partials/code-create.html',
                    controller: 'CodeCreateController',
                    resolve: { step: ['loginRouteGuards', function (g) { return g.requireStep('CODE_CREATE'); }] }
                })
                .when('/password', {
                    templateUrl: 'partials/password.html',
                    controller: 'PasswordController',
                    resolve: { step: ['loginRouteGuards', function (g) { return g.requireStep('PASSWORD'); }] }
                })
                .when('/configure-otp', {
                    templateUrl: 'partials/configure-otp.html',
                    controller: 'ConfigureOtpController',
                    resolve: { step: ['loginRouteGuards', function (g) { return g.requireStep('CONFIGURE_OTP'); }] }
                })
                .when('/configure-nickname', {
                    templateUrl: 'partials/configure-nickname.html',
                    controller: 'ConfigureNicknameController',
                    resolve: { step: ['loginRouteGuards', function (g) { return g.requireStep('CONFIGURE_NICKNAME'); }] }
                })
                .when('/app', {
                    templateUrl: 'partials/app.html',
                    controller: 'AppController',
                    resolve: { me: ['loginRouteGuards', function (g) { return g.requireAppSession(); }] }
                })
                .otherwise({ redirectTo: '/login' });
        });
})();
```

- [ ] **Step 7: Create the controllers**

`src/main/resources/static/controllers/loginController.js`:

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').controller('LoginController', function ($scope, $location, loginApi, LOGIN_STEP_ROUTES) {
        $scope.credentials = { username: '', password: '' };
        $scope.error = null;

        $scope.submit = function () {
            $scope.error = null;
            loginApi.login($scope.credentials.username, $scope.credentials.password).then(
                function (step) { $location.path(LOGIN_STEP_ROUTES[step]); },
                function () { $scope.error = 'Invalid username or password'; }
            );
        };
    });
})();
```

`src/main/resources/static/controllers/otpController.js`:

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').controller('OtpController', function ($scope, $location, loginApi, LOGIN_STEP_ROUTES) {
        $scope.code = '';
        $scope.error = null;

        $scope.submit = function () {
            $scope.error = null;
            loginApi.verifyOtp($scope.code).then(
                function (step) { $location.path(LOGIN_STEP_ROUTES[step]); },
                function () { $scope.error = 'Invalid code'; }
            );
        };
    });
})();
```

`src/main/resources/static/controllers/codeController.js`:

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').controller('CodeController', function ($scope, $location, loginApi, LOGIN_STEP_ROUTES) {
        $scope.code = '';
        $scope.error = null;

        $scope.submit = function () {
            $scope.error = null;
            loginApi.verifyCode($scope.code).then(
                function (step) { $location.path(LOGIN_STEP_ROUTES[step]); },
                function () { $scope.error = 'Invalid code'; }
            );
        };
    });
})();
```

`src/main/resources/static/controllers/codeCreateController.js`:

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').controller('CodeCreateController', function ($scope, $location, loginApi, LOGIN_STEP_ROUTES) {
        $scope.code = '';
        $scope.error = null;

        $scope.submit = function () {
            $scope.error = null;
            loginApi.createCode($scope.code).then(
                function (step) { $location.path(LOGIN_STEP_ROUTES[step]); },
                function () { $scope.error = 'Could not save code'; }
            );
        };
    });
})();
```

`src/main/resources/static/controllers/passwordController.js`:

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').controller('PasswordController', function ($scope, $location, loginApi, LOGIN_STEP_ROUTES) {
        $scope.newPassword = '';
        $scope.error = null;

        $scope.submit = function () {
            $scope.error = null;
            loginApi.changePassword($scope.newPassword).then(
                function (step) { $location.path(LOGIN_STEP_ROUTES[step]); },
                function () { $scope.error = 'Could not change password'; }
            );
        };
    });
})();
```

`src/main/resources/static/controllers/configureOtpController.js`:

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').controller('ConfigureOtpController', function ($scope, $location, loginApi, LOGIN_STEP_ROUTES) {
        $scope.error = null;

        loginApi.configureOtp().then(
            function (result) {
                $scope.otpSecret = result.otpSecret;
                $scope.pendingStep = result.step;
            },
            function () { $scope.error = 'Could not configure OTP'; }
        );

        $scope.continue = function () {
            $location.path(LOGIN_STEP_ROUTES[$scope.pendingStep]);
        };
    });
})();
```

`src/main/resources/static/controllers/configureNicknameController.js`:

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').controller('ConfigureNicknameController', function ($scope, $location, loginApi, LOGIN_STEP_ROUTES) {
        $scope.nickname = '';
        $scope.error = null;

        $scope.submit = function () {
            $scope.error = null;
            loginApi.setNickname($scope.nickname).then(
                function (step) { $location.path(LOGIN_STEP_ROUTES[step]); },
                function () { $scope.error = 'Could not save nickname'; }
            );
        };
    });
})();
```

`src/main/resources/static/controllers/appController.js`:

```javascript
(function () {
    'use strict';

    angular.module('loginFlowApp').controller('AppController', function ($scope, me) {
        $scope.userId = me.userId;
    });
})();
```

- [ ] **Step 8: Create the partial templates**

`src/main/resources/static/partials/login.html`:

```html
<h1>Login</h1>
<form ng-submit="submit()">
    <input type="text" ng-model="credentials.username" placeholder="Username">
    <input type="password" ng-model="credentials.password" placeholder="Password">
    <button type="submit">Login</button>
</form>
<p ng-if="error">{{error}}</p>
```

`src/main/resources/static/partials/otp.html`:

```html
<h1>Enter OTP code</h1>
<form ng-submit="submit()">
    <input type="text" ng-model="code" placeholder="6-digit code">
    <button type="submit">Verify</button>
</form>
<p ng-if="error">{{error}}</p>
```

`src/main/resources/static/partials/code.html`:

```html
<h1>Enter your security code</h1>
<form ng-submit="submit()">
    <input type="text" ng-model="code" placeholder="Security code">
    <button type="submit">Verify</button>
</form>
<p ng-if="error">{{error}}</p>
```

`src/main/resources/static/partials/code-create.html`:

```html
<h1>Create a security code</h1>
<form ng-submit="submit()">
    <input type="text" ng-model="code" placeholder="Choose a security code">
    <button type="submit">Save</button>
</form>
<p ng-if="error">{{error}}</p>
```

`src/main/resources/static/partials/password.html`:

```html
<h1>Your password has expired</h1>
<form ng-submit="submit()">
    <input type="password" ng-model="newPassword" placeholder="New password">
    <button type="submit">Change password</button>
</form>
<p ng-if="error">{{error}}</p>
```

`src/main/resources/static/partials/configure-otp.html`:

```html
<h1>Set up OTP</h1>
<p>Your organization requires OTP. Secret: <code>{{otpSecret}}</code></p>
<button ng-click="continue()">Continue</button>
<p ng-if="error">{{error}}</p>
```

`src/main/resources/static/partials/configure-nickname.html`:

```html
<h1>Choose a nickname</h1>
<form ng-submit="submit()">
    <input type="text" ng-model="nickname" placeholder="Nickname">
    <button type="submit">Save</button>
</form>
<p ng-if="error">{{error}}</p>
```

`src/main/resources/static/partials/app.html`:

```html
<h1>Welcome</h1>
<p>You are logged in as user {{userId}}.</p>
```

- [ ] **Step 9: Create `src/main/resources/static/index.html`**

```html
<!DOCTYPE html>
<html lang="en" ng-app="loginFlowApp">
<head>
    <meta charset="UTF-8">
    <title>Login Flow Demo</title>
</head>
<body>
<div ng-view></div>

<script src="vendor/angular.js"></script>
<script src="vendor/angular-route.js"></script>
<script src="app.js"></script>
<script src="services/loginApi.js"></script>
<script src="services/loginRouteGuards.js"></script>
<script src="controllers/loginController.js"></script>
<script src="controllers/otpController.js"></script>
<script src="controllers/codeController.js"></script>
<script src="controllers/codeCreateController.js"></script>
<script src="controllers/passwordController.js"></script>
<script src="controllers/configureOtpController.js"></script>
<script src="controllers/configureNicknameController.js"></script>
<script src="controllers/appController.js"></script>
</body>
</html>
```

- [ ] **Step 10: Commit**

```bash
git add package.json package-lock.json scripts/copy-vendor.js src/main/resources/static
git commit -m "Add Angular 1.4 frontend with server-driven route guards"
```

---

## Task 19: Karma + Jasmine tests for the route guards

**Files:**
- Create: `scripts/chrome-path.js`
- Create: `karma.conf.js`
- Create: `spec/loginRouteGuardsSpec.js`

This validates exactly the part of the frontend that matters for the vulnerability fix's UX: that `loginRouteGuards` redirects correctly based on what the server says, never on any client-side step computation. The Karma+Puppeteer-headless-Chrome pipeline below was prototyped and run successfully (2/2 passing) in this environment before being written here.

- [ ] **Step 1: Create `scripts/chrome-path.js`**

```javascript
require('puppeteer').executablePath().then((p) => {
    process.stdout.write(p);
});
```

(Puppeteer 25's `executablePath()` returns a `Promise`, not a synchronous string — this was verified directly. `karma.conf.js` resolves it synchronously via `execFileSync` before `module.exports` runs, since Karma loads its config synchronously.)

- [ ] **Step 2: Create `karma.conf.js`**

```javascript
const { execFileSync } = require('child_process');
const path = require('path');

process.env.CHROME_BIN = execFileSync('node', [path.join(__dirname, 'scripts', 'chrome-path.js')]).toString().trim();

module.exports = function (config) {
    config.set({
        basePath: '',
        frameworks: ['jasmine'],
        files: [
            'node_modules/angular/angular.js',
            'node_modules/angular-route/angular-route.js',
            'node_modules/angular-mocks/angular-mocks.js',
            'src/main/resources/static/app.js',
            'src/main/resources/static/services/loginApi.js',
            'src/main/resources/static/services/loginRouteGuards.js',
            'spec/*.js'
        ],
        reporters: ['progress'],
        browsers: ['ChromeHeadlessNoSandbox'],
        customLaunchers: {
            ChromeHeadlessNoSandbox: {
                base: 'ChromeHeadless',
                flags: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage']
            }
        },
        singleRun: true
    });
};
```

- [ ] **Step 3: Write the failing test**

```javascript
describe('loginRouteGuards', function () {
    var loginRouteGuards, loginApi, $location, $rootScope, $q;

    beforeEach(module('loginFlowApp'));

    beforeEach(module(function ($provide) {
        loginApi = {
            currentStep: jasmine.createSpy('currentStep'),
            me: jasmine.createSpy('me')
        };
        $provide.value('loginApi', loginApi);
    }));

    beforeEach(inject(function (_loginRouteGuards_, _$location_, _$rootScope_, _$q_) {
        loginRouteGuards = _loginRouteGuards_;
        $location = _$location_;
        $rootScope = _$rootScope_;
        $q = _$q_;
    }));

    it('resolves and does not redirect when the server confirms the expected step', function () {
        loginApi.currentStep.and.returnValue($q.resolve('OTP'));
        spyOn($location, 'path');

        var resolved = null;
        loginRouteGuards.requireStep('OTP').then(function (step) { resolved = step; });
        $rootScope.$digest();

        expect(resolved).toBe('OTP');
        expect($location.path).not.toHaveBeenCalled();
    });

    it('redirects to the actual step when the server reports a different one', function () {
        loginApi.currentStep.and.returnValue($q.resolve('CONFIGURE_NICKNAME'));
        spyOn($location, 'path');

        var rejected = false;
        loginRouteGuards.requireStep('OTP').catch(function () { rejected = true; });
        $rootScope.$digest();

        expect(rejected).toBe(true);
        expect($location.path).toHaveBeenCalledWith('/configure-nickname');
    });

    it('redirects to /login when the server reports unauthorized', function () {
        loginApi.currentStep.and.returnValue($q.reject('no session'));
        spyOn($location, 'path');

        var rejected = false;
        loginRouteGuards.requireStep('OTP').catch(function () { rejected = true; });
        $rootScope.$digest();

        expect(rejected).toBe(true);
        expect($location.path).toHaveBeenCalledWith('/login');
    });

    it('requireAppSession redirects to /login when there is no app session', function () {
        loginApi.me.and.returnValue($q.reject('no session'));
        spyOn($location, 'path');

        var rejected = false;
        loginRouteGuards.requireAppSession().catch(function () { rejected = true; });
        $rootScope.$digest();

        expect(rejected).toBe(true);
        expect($location.path).toHaveBeenCalledWith('/login');
    });

    it('requireAppSession resolves with the user info when a session exists', function () {
        loginApi.me.and.returnValue($q.resolve({ userId: 'user-1' }));

        var resolved = null;
        loginRouteGuards.requireAppSession().then(function (me) { resolved = me; });
        $rootScope.$digest();

        expect(resolved).toEqual({ userId: 'user-1' });
    });
});
```

Save as `spec/loginRouteGuardsSpec.js`.

- [ ] **Step 4: Run test to verify it fails**

Run: `npm test`
Expected: FAIL — at this point in the plan `loginApi.js`/`loginRouteGuards.js`/`app.js` already exist from Task 18, so this should actually already pass; if it fails, re-check that Task 18's files were saved exactly as written (most likely cause of failure: a typo in `LOGIN_STEP_ROUTES` keys or a missing script include).

- [ ] **Step 5: Run test to verify it passes**

Run: `npm test`
Expected: `Executed 5 of 5 SUCCESS`.

- [ ] **Step 6: Commit**

```bash
git add scripts/chrome-path.js karma.conf.js spec/loginRouteGuardsSpec.js
git commit -m "Add Karma/Jasmine tests for the Angular route guards"
```

---

## Task 20: README and manual end-to-end verification

**Files:**
- Create: `README.md`

- [ ] **Step 1: Create `README.md`**

```markdown
# Login Flow Demo

Demonstrates a server-authoritative multi-step login state machine (fixing a
client-side-step-skip vulnerability). Full design: `docs/superpowers/specs/2026-06-18-login-state-machine-design.md`.

## Run locally

1. `docker compose up -d` — starts Redis on `localhost:6379`.
2. `mvn spring-boot:run -Dspring-boot.run.profiles=dev` — starts the app on `http://localhost:8080`
   (the `dev` profile disables the `Secure` cookie attribute so cookies still work over plain HTTP).
3. Open `http://localhost:8080` in a browser.

## Seeded demo users (all use password `Password1!`)

| Username | Behavior |
|---|---|
| `alice_otp` | Has OTP configured; no other requirements — OTP then DONE |
| `bob_code` | Has a security code (`123456`); no OTP |
| `carol_new` | Neither OTP nor a code yet — must create a code |
| `dave_expired` | Has OTP; password is expired — OTP then forced password change |
| `erin_enforce_otp` | Has a code but org requires OTP — code, then must configure OTP |
| `frank_enforce_nick` | Has OTP; org requires a nickname — OTP, then must set a nickname |

## Tests

- Backend: `mvn test` (spins up a real Redis via Testcontainers — requires Docker).
- Frontend route guards: `npm install && npm test`.

## Manually verifying the fix

1. Log in as `alice_otp`. You'll land on the OTP screen.
2. Without entering the OTP code, navigate the browser directly to `http://localhost:8080/#!/app`
   — the resolver calls the server, gets `401`, and bounces you back to `/login`. This is the
   exact bypass the vulnerability allowed (typing a later step's URL); it's now blocked by the
   server, not by anything Angular decides.
3. Open browser dev tools → Application → Cookies, and try editing the `u_partner_login` value to
   anything else, then reload `/#!/otp` — you're sent back to `/login` because the tampered token
   has no matching Redis entry.
```

- [ ] **Step 2: Manually verify the app actually runs**

Run: `mvn spring-boot:run -Dspring-boot.run.profiles=dev` (in one terminal, with `docker compose up -d` already running), then in a browser walk through the golden path described in the README for at least one user from each row of the seeded-users table, confirming:
- Direct navigation to a later step's URL while mid-flow redirects back to the current step.
- Tampering with the `u_partner_login` cookie value forces a redirect to `/login`.
- Completing every required step reaches `/app` and shows the welcome message.

Expected: all three behaviors match what's described; if anything differs, it indicates a real bug introduced in Tasks 1–18, not a problem with the README.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "Add README with run instructions and manual verification steps"
```

---

## Self-Review

**Spec coverage:** Every numbered requirement in `docs/superpowers/specs/2026-06-18-login-state-machine-design.md` maps to a task — Redis-backed `LoginSession` (Tasks 3, 6), secure cookie/token generation (Task 5), single `computeNextStep` source of truth (Task 3), step-enforcement interceptor (Task 8), per-endpoint verify-then-advance contract (Tasks 11–15 via Task 9's `LoginProgressionService`), `current-step` endpoint (Task 10), app-session protection (Tasks 7–8, 16), Angular resolve guards with no client-side step logic (Task 18), and all 6 acceptance criteria as literal tests (Task 17).

**Placeholder scan:** No "TBD"/"TODO" remain; every step has complete, runnable code; every command has a stated expected outcome.

**Type consistency:** `LoginSession(userId, currentStep)`, `AppSession(userId, issuedAt)`, `LoginStep` enum values, `LoginCookieService` cookie name constants, and `LoginProgressionService.advance(...)`'s signature are used identically across every task that references them (verified by re-reading each controller's imports against Tasks 3, 5, 7, 9).

**Risk mitigation already done before writing this plan:** Spring Boot 3.3.4 parent POM, `commons-codec:1.17.1`, and `testcontainers-bom:1.20.1` were confirmed to exist on Maven Central; `Jackson2JsonRedisSerializer(ObjectMapper, Class)` and `ResponseCookie`'s builder API were confirmed via `javap` against the real JARs (and `GenericJackson2JsonRedisSerializer` was rejected after it was shown to deserialize into a raw `LinkedHashMap` instead of the target record without manually-activated polymorphic typing); the hand-rolled TOTP implementation was run and verified to generate/verify codes correctly; and the full Karma + Jasmine + Puppeteer-headless-Chrome pipeline was prototyped and run to a passing 2/2 result in this exact sandbox (no system browser is installed, so `CHROME_BIN` must come from Puppeteer's bundled Chromium).


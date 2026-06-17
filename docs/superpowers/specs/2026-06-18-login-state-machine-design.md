# Server-authoritative multi-step login state machine

Date: 2026-06-18
Status: Approved (pending implementation plan)

## Problem

This repo starts empty. We are building a small but real Spring Boot + Angular 1.4
application that demonstrates and fixes a specific Broken Access Control vulnerability
in multi-step login flows:

> A user who enters the correct username/password can type the URL of a *later* step
> directly (e.g. `STEP_CONFIGURE_NICKNAME`) and skip required steps such as OTP
> verification or a forced password change.

Root cause: the step-sequencing logic lives in the Angular client. The client receives
a text label for "what step am I on" and decides for itself where to navigate next.
The server never checks "is this user actually allowed to be at this step right now,"
so any step's endpoint can be called directly once the user holds *any* valid partial
login cookie.

The system also runs multiple instances behind a load balancer, so in-memory
server-side state (e.g. a step counter held in an instance's heap) is not viable —
state must live in a shared store (Redis).

## Goals

- Make the server the single authority for "which step is this login session allowed
  to access right now," and enforce it on every step endpoint.
- Make login-session state survive across instances behind the load balancer (Redis).
- Keep the existing externally-visible mechanism (a cookie named `u_partner_login`
  set after username/password) but make its value a cryptographically unguessable
  token instead of anything derivable/sequential.
- Fully protect the "real" application behind a separate, only-issued-on-completion
  session (`APP_SESSION`), independent of the login-step session.
- Reduce Angular's role in the login flow to "ask the server what step I'm on, render
  it" — no client-side step decisions.

## Non-goals (explicitly out of scope for this spec)

- Rate limiting / lockout on repeated failed OTP or password attempts.
- Real SMS/email delivery for OTP or security codes (TOTP is verified against a
  server-held secret; nothing is actually sent anywhere).
- Account recovery / forgot-password flows.
- Production-grade persistence (Postgres/etc.) — an in-memory `User` repository is
  sufficient to exercise every branch of the state machine.
- Any visual design beyond minimal functional forms for each step.

## Architecture

### `LoginStep` enum

```java
enum LoginStep { OTP, CODE, CODE_CREATE, PASSWORD, CONFIGURE_OTP, CONFIGURE_NICKNAME, DONE }
```

### `User` (in-memory repository, seeded with multiple demo users covering each branch)

Fields: `id, username, passwordHash, otpSecret (nullable), securityCodeHash (nullable),
passwordExpired, enforceOtp, enforceNickname, nickname (nullable)`.

- `hasOtp()` = `otpSecret != null`
- `hasSecurityCode()` = `securityCodeHash != null`
- "security code" = a user-chosen numeric PIN (e.g. 6 digits), stored as a BCrypt hash,
  set during `CODE_CREATE` and verified during `CODE` on later logins (alternative
  second factor for users without OTP configured).

### `LoginSession` — the only thing stored in Redis

```java
record LoginSession(String userId, LoginStep currentStep) {}
```

Deliberately minimal. Every other flag the state machine needs (`passwordExpired`,
`hasOtp`, `enforceNickname`, `nickname != null`, ...) is read fresh from the `User`
repository at decision time, because that's where those flags are actually mutated
when a step's endpoint succeeds. Duplicating them into the Redis value would create a
second copy that could drift from the `User` row; keeping Redis to `{userId,
currentStep}` removes that failure mode entirely.

Redis key: `login:partial:<token>`, where `<token>` is the value carried in the
`u_partner_login` cookie. TTL = 10 minutes, refreshed (re-`SET` with new TTL) on every
successful step transition. The key is deleted outright once `currentStep` becomes
`DONE`.

### `computeNextStep(User u, LoginStep completedStep)` — single source of truth for branching

```java
LoginStep computeNextStep(User u, LoginStep completedStep) {
    if (completedStep == null) {                 // right after username/password
        if (u.hasOtp())            return OTP;
        if (u.hasSecurityCode())   return CODE;
        return CODE_CREATE;
    }
    if (u.isPasswordExpired())                         return PASSWORD;
    if (u.isEnforceOtp() && !u.hasOtp())                return CONFIGURE_OTP;
    if (u.isEnforceNickname() && u.getNickname()==null) return CONFIGURE_NICKNAME;
    return DONE;
}
```

This is the *only* place branching logic exists. It is called both right after
username/password succeeds and after every step endpoint's verification succeeds.
Nothing else in the codebase decides "what step comes next."

### Cookies

| Cookie | Set when | Redis key | Contents | TTL |
|---|---|---|---|---|
| `u_partner_login` | username/password correct | `login:partial:<token>` | `LoginSession` | 10 min, refreshed per step |
| `APP_SESSION` | `currentStep` reaches `DONE` | `app:session:<token>` | `{userId, issuedAt}` | configurable sliding window (default 30 min) |

Both tokens are generated with `SecureRandom`, ≥128 bits, Base64-url encoded — never
derived from `userId` or any sequential/guessable value. Cookie attributes: `HttpOnly;
Secure; SameSite=Lax; Path=/`. (`Secure` requires HTTPS; local dev runs over a
`dev` Spring profile that relaxes this so the cookie is still sent over plain HTTP
during local testing — see Open Questions.)

On reaching `DONE`: the `login:partial:<token>` key is deleted, the `u_partner_login`
cookie is cleared (`Max-Age=0`), and a freshly generated `APP_SESSION` token/cookie is
issued. This prevents session fixation (the partial-login token never becomes the
final session token) and ensures a stale partial cookie can't be replayed afterward.

### Enforcement: `@RequiresLoginStep` + `LoginStepInterceptor`

Each step's controller method is annotated with the step it serves:

```java
@RequiresLoginStep(LoginStep.OTP)
@PostMapping("/api/login/otp/verify")
ResponseEntity<?> verifyOtp(...) { ... }
```

A single `HandlerInterceptor` runs before every annotated handler:

1. Read the `u_partner_login` cookie. Missing, or no matching Redis key (expired or
   never existed) → `401`.
2. Load the `LoginSession`. If `session.currentStep() != @RequiresLoginStep` value on
   the matched handler → `409` with body `{ "currentStep": "<actual step>" }` so the
   client can redirect to the correct step without guessing.
3. Otherwise, let the request through. The resolved `LoginSession` (and therefore
   `userId`) is made available to the controller via a custom argument resolver, so
   controllers never re-parse the cookie themselves.

This is the single chokepoint that makes step-skipping impossible: every step
endpoint goes through it, and it is driven entirely by server-held Redis state, never
by anything the client asserts.

### Step endpoint contract (applies to every step)

1. Verify the step's own data against server-side truth — e.g., recompute the TOTP
   code from `user.otpSecret` and compare; compare the submitted PIN against
   `securityCodeHash` via BCrypt; validate a new password against policy. The client
   asserting "I completed this" is never sufficient on its own — verification must
   succeed.
2. On success, persist the resulting change on the `User` row (clear
   `passwordExpired`, store a new `otpSecret`, store the chosen PIN hash, store
   `nickname`, etc.).
3. Call `computeNextStep(user, thisStep)`. Overwrite the *same* Redis key
   (`login:partial:<token>`) with `{userId, currentStep: <next>}`, refreshing the TTL.
4. If the next step is `DONE`: delete the partial Redis key, clear the
   `u_partner_login` cookie, mint `APP_SESSION`, respond `{ "step": "DONE" }`.
   Otherwise respond `{ "step": "<next>" }`.

### `GET /api/login/current-step`

Read-only equivalent of the interceptor's lookup (cookie → Redis → current step),
used by the Angular route resolver to ask "where am I allowed to be" without mutating
anything. Same 401-if-missing/expired behavior.

### Protecting the real application

A second, independent interceptor (`@RequiresAppSession`, applied to a base path like
`/api/app/**`) checks the `APP_SESSION` cookie against `app:session:<token>` in Redis.
Missing or expired → `401`, regardless of what URL was requested. This is kept
separate from `LoginStepInterceptor` — a partial login session and a completed app
session have different shapes and lifetimes, and conflating them risks a partial
session accidentally satisfying an app-level check.

## Frontend (Angular 1.4)

Routes (`ngRoute`): `/login`, `/otp`, `/code`, `/code-create`, `/password`,
`/configure-otp`, `/configure-nickname`, `/app`.

Every step route gets a `resolve` that calls `GET /api/login/current-step` before the
route activates:

- Response step matches the route → proceed, render.
- Response step differs → `$location.path()` to the route for the *actual* step
  returned by the server (avoids a flash of the wrong screen).
- `401` → redirect to `/login`.

All client-side "what step comes next" branching is removed. After submitting a
step's form, Angular reads the `step` field from that *response* (not from any
client-side computation) and navigates there. The resolver guard on route entry exists
purely to avoid rendering a stale/wrong screen if the user navigates directly or hits
back/forward — it is UX polish, not a security boundary. Security is enforced
exclusively by the server-side interceptors described above, regardless of what the
client does or doesn't check.

`/app`'s resolver calls a protected endpoint (`GET /api/app/me`); `401` → redirect to
`/login`.

Karma + Jasmine tests cover the resolvers only: mock `$httpBackend` responses for each
possible step value and for `401`, assert the correct redirect happens in each case.

## Tech stack

- Java 17, Spring Boot 3.x, Maven.
- `spring-boot-starter-web`, `spring-boot-starter-data-redis` (`RedisTemplate` with a
  Jackson-based JSON value serializer for `LoginSession`).
- TOTP (RFC 6238): a small dedicated library (e.g. `de.taimos:totp`) rather than
  hand-rolling HMAC-SHA1/Base32 ourselves.
- `spring-security-crypto` for `BCryptPasswordEncoder` only (password and PIN
  hashing) — no full Spring Security filter chain is introduced.
- Docker Compose with a single `redis:7` service for local development.
- Testcontainers (`redis` module) for tests that need real Redis behavior (TTL
  expiry, simulated multi-instance access).
- Angular 1.4 + `angular-route`, included as plain `<script>` tags under
  `src/main/resources/static` (no Node build pipeline) — Spring Boot serves it
  directly as static content.
- Karma + Jasmine for the route-resolver tests (dev-time only, not packaged into the
  Spring Boot artifact).

## Project layout

```
login-flow/
  docker-compose.yml
  pom.xml
  src/main/java/.../login/
    LoginStep.java                  (enum)
    LoginSession.java               (record)
    LoginStateMachine.java          (computeNextStep)
    LoginCookieService.java         (token generation, cookie read/write helpers)
    LoginSessionRepository.java     (RedisTemplate wrapper: get/put/delete/refresh-TTL)
    RequiresLoginStep.java          (annotation)
    LoginStepInterceptor.java
    AppSessionInterceptor.java
    controller/
      LoginController.java          (POST /api/login)
      OtpController.java            (POST /api/login/otp/verify)
      CodeController.java           (POST /api/login/code/verify, /code/create)
      PasswordController.java       (POST /api/login/password)
      ConfigureOtpController.java
      ConfigureNicknameController.java
      CurrentStepController.java    (GET /api/login/current-step)
    user/                           (User entity, in-memory UserRepository, seed data)
    app/                            (AppController — protected demo endpoint /api/app/me)
  src/main/resources/static/        (Angular 1.4 app)
  src/test/java/...                 (mirrors structure above)
```

## Test plan (mapped to acceptance criteria)

| Acceptance criteria | Test |
|---|---|
| Correct user/pass, but direct request to `CONFIGURE_NICKNAME` while session is at `OTP` → blocked (409), forced back to OTP | `LoginStepInterceptorTest`: seed a Redis session at `OTP`, call the nickname endpoint, assert `409` and body `currentStep=OTP` |
| Calling a real app API before `DONE` (only partial cookie held) → 401 | `AppSessionInterceptorTest`: only `u_partner_login` set, call `/api/app/me`, assert `401` |
| Tampered/garbage cookie value → 401 (not guessable/forgeable) | `LoginStepInterceptorTest`: random cookie value with no Redis match, assert `401` |
| Walking every step in correct order → `DONE`, `APP_SESSION` issued, app reachable | End-to-end `MockMvc` test driving one seeded user (has OTP, `enforceNickname=true`) through every step in sequence |
| Partial login session idle >10 minutes → Redis key expires → back to login | Testcontainers Redis test using a short TTL override (e.g. 2s) instead of sleeping 10 real minutes |
| Login on instance A, OTP submitted on instance B → still works correctly | Test constructs two separate service instances (two `RedisTemplate`s) pointed at the same Testcontainers Redis, simulating cross-instance access via the shared token |

Additional unit coverage: `LoginStateMachineTest` exercises `computeNextStep`
directly for every branch combination (matrix of `hasOtp`/`hasSecurityCode`/
`passwordExpired`/`enforceOtp`/`enforceNickname`), independent of Spring/Redis.

## Open questions / risks to confirm during implementation

- `Secure` cookie attribute requires HTTPS; local dev (`http://localhost`) needs a
  `dev` Spring profile or config flag that omits `Secure` so manual testing isn't
  blocked. This does not weaken the production posture — it's dev-only.
- `APP_SESSION` TTL/refresh policy (sliding vs fixed) is not specified by the original
  acceptance criteria; this spec defaults to a 30-minute sliding window, refreshed on
  each authenticated request to `/api/app/**`. Flag if a different policy is needed.

;; On-chain Multi-Factor Authentication Smart Contract
;; Version: 1.0.0

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_ALREADY_REGISTERED (err u101))
(define-constant ERR_NOT_REGISTERED (err u102))
(define-constant ERR_INVALID_CODE (err u103))
(define-constant ERR_CODE_EXPIRED (err u104))
(define-constant ERR_ATTEMPTS_EXCEEDED (err u105))

;; Data Variables
(define-data-var max-attempts uint u3)
(define-data-var code-validity-blocks uint u144) ;; ~24 hours in blocks

;; Data Maps
(define-map user-profiles
    principal
    {
        registered: bool,
        recovery-address: (optional principal),
        last-auth-height: uint,
        auth-attempts: uint,
        backup-codes: (list 5 uint),
        device-signatures: (list 3 (buff 65)),
    }
)

(define-map auth-sessions
    principal
    {
        code: uint,
        expiry: uint,
        verified: bool,
    }
)

;; Private Functions
(define-private (validate-auth-code
        (user principal)
        (submitted-code uint)
    )
    (let (
            (session (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED))
            (current-height burn-block-height)
        )
        (asserts! (<= current-height (get expiry session)) ERR_CODE_EXPIRED)
        (asserts! (is-eq (get code session) submitted-code) ERR_INVALID_CODE)
        (ok true)
    )
)

(define-private (increment-auth-attempts (user principal))
    (let (
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
            (current-attempts (+ (get auth-attempts profile) u1))
        )
        (asserts! (< current-attempts (var-get max-attempts))
            ERR_ATTEMPTS_EXCEEDED
        )
        (map-set user-profiles user
            (merge profile { auth-attempts: current-attempts })
        )
        (ok true)
    )
)

(define-private (reset-auth-attempts (user principal))
    (let ((profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED)))
        (map-set user-profiles user (merge profile { auth-attempts: u0 }))
        (ok true)
    )
)

;; Public Functions
(define-public (register-user (recovery-address (optional principal)))
    (let ((user tx-sender))
        (asserts! (is-none (map-get? user-profiles user)) ERR_ALREADY_REGISTERED)
        (map-set user-profiles user {
            registered: true,
            recovery-address: recovery-address,
            last-auth-height: u0,
            auth-attempts: u0,
            backup-codes: (list u0 u0 u0 u0 u0),
            device-signatures: (list 0x000000 0x000000 0x000000),
        })
        (ok true)
    )
)

(define-public (initiate-auth)
    (let (
            (user tx-sender)
            (auth-code burn-block-height) ;; Using block height as seed (simplified)
            (expiry-height (+ burn-block-height (var-get code-validity-blocks)))
        )
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (map-set auth-sessions user {
            code: auth-code,
            expiry: expiry-height,
            verified: false,
        })
        (ok auth-code)
    )
)

(define-public (verify-auth-code (submitted-code uint))
    (let ((user tx-sender))
        (try! (increment-auth-attempts user))
        (try! (validate-auth-code user submitted-code))
        (map-set auth-sessions user
            (merge (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED) { verified: true })
        )
        (try! (reset-auth-attempts user))
        (ok true)
    )
)

(define-public (add-backup-code (code uint))
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
        )
        (map-set user-profiles user
            (merge profile { backup-codes: (unwrap-panic (as-max-len? (append (get backup-codes profile) code) u5)) })
        )
        (ok true)
    )
)

(define-public (add-device-signature (signature (buff 65)))
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
        )
        (map-set user-profiles user
            (merge profile { device-signatures: (unwrap-panic (as-max-len? (append (get device-signatures profile) signature) u3)) })
        )
        (ok true)
    )
)

;; Read-only Functions
(define-read-only (get-user-profile (user principal))
    (ok (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
)

(define-read-only (is-auth-verified (user principal))
    (ok (get verified (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED)))
)

;; Admin Functions
(define-public (update-max-attempts (new-max uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set max-attempts new-max)
        (ok true)
    )
)
(define-constant ERR_INVALID_TOTP (err u200))
(define-constant ERR_TOTP_WINDOW_EXPIRED (err u201))
(define-constant ERR_SECRET_NOT_SET (err u202))

(define-data-var totp-window-seconds uint u30)
(define-data-var totp-tolerance uint u1)

(define-map user-totp-secrets
    principal
    {
        secret-hash: (buff 32),
        last-used-timestamp: uint,
        enabled: bool,
    }
)

(define-private (get-current-time-window)
    (/ burn-block-height (var-get totp-window-seconds))
)

(define-private (hash-totp-input
        (secret-hash (buff 32))
        (time-window uint)
    )
    (sha256 secret-hash)
)

(define-private (generate-totp-code
        (secret-hash (buff 32))
        (time-window uint)
    )
    (let ((hash-result (hash-totp-input secret-hash time-window)))
        (mod (+ (len hash-result) time-window) u1000000)
    )
)

(define-private (validate-totp-code
        (user principal)
        (submitted-code uint)
    )
    (let (
            (totp-data (unwrap! (map-get? user-totp-secrets user) ERR_SECRET_NOT_SET))
            (current-window (get-current-time-window))
            (secret-hash (get secret-hash totp-data))
            (tolerance (var-get totp-tolerance))
        )
        (asserts! (get enabled totp-data) ERR_SECRET_NOT_SET)
        (asserts! (> current-window (get last-used-timestamp totp-data))
            ERR_TOTP_WINDOW_EXPIRED
        )
        (let ((valid-codes (list
                (generate-totp-code secret-hash (- current-window tolerance))
                (generate-totp-code secret-hash current-window)
                (generate-totp-code secret-hash (+ current-window tolerance))
            )))
            (asserts! (is-some (index-of valid-codes submitted-code))
                ERR_INVALID_TOTP
            )
            (map-set user-totp-secrets user
                (merge totp-data { last-used-timestamp: current-window })
            )
            (ok true)
        )
    )
)

(define-public (setup-totp (secret-hash (buff 32)))
    (let ((user tx-sender))
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (map-set user-totp-secrets user {
            secret-hash: secret-hash,
            last-used-timestamp: u0,
            enabled: true,
        })
        (ok true)
    )
)

(define-public (verify-totp-auth (totp-code uint))
    (let ((user tx-sender))
        (try! (validate-totp-code user totp-code))
        (map-set auth-sessions user
            (merge (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED) { verified: true })
        )
        (try! (reset-auth-attempts user))
        (ok true)
    )
)

(define-public (disable-totp)
    (let (
            (user tx-sender)
            (totp-data (unwrap! (map-get? user-totp-secrets user) ERR_SECRET_NOT_SET))
        )
        (map-set user-totp-secrets user (merge totp-data { enabled: false }))
        (ok true)
    )
)

(define-read-only (is-totp-enabled (user principal))
    (match (map-get? user-totp-secrets user)
        totp-data (ok (get enabled totp-data))
        (ok false)
    )
)

(define-public (update-totp-window (new-window uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set totp-window-seconds new-window)
        (ok true)
    )
)
(define-constant ERR_INSUFFICIENT_GUARDIANS (err u300))
(define-constant ERR_GUARDIAN_ALREADY_EXISTS (err u301))
(define-constant ERR_NOT_GUARDIAN (err u302))
(define-constant ERR_RECOVERY_NOT_INITIATED (err u303))
(define-constant ERR_RECOVERY_EXPIRED (err u304))
(define-constant ERR_ALREADY_VOTED (err u305))

(define-data-var min-guardians uint u3)
(define-data-var recovery-period-blocks uint u1008)

(define-map user-guardians
    {
        user: principal,
        guardian: principal,
    }
    {
        approved: bool,
        added-at: uint,
    }
)

(define-map guardian-count
    principal
    uint
)

(define-map recovery-requests
    principal
    {
        new-owner: principal,
        initiated-at: uint,
        votes: uint,
        executed: bool,
        required-votes: uint,
    }
)

(define-map recovery-votes
    {
        user: principal,
        guardian: principal,
    }
    bool
)

(define-private (is-guardian
        (user principal)
        (guardian principal)
    )
    (match (map-get? user-guardians {
        user: user,
        guardian: guardian,
    })
        guardian-data (get approved guardian-data)
        false
    )
)

(define-private (get-guardian-count (user principal))
    (default-to u0 (map-get? guardian-count user))
)

(define-private (increment-guardian-count (user principal))
    (map-set guardian-count user (+ (get-guardian-count user) u1))
)

(define-private (decrement-guardian-count (user principal))
    (map-set guardian-count user (- (get-guardian-count user) u1))
)

(define-public (add-guardian (guardian principal))
    (let ((user tx-sender))
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (asserts!
            (is-none (map-get? user-guardians {
                user: user,
                guardian: guardian,
            }))
            ERR_GUARDIAN_ALREADY_EXISTS
        )
        (map-set user-guardians {
            user: user,
            guardian: guardian,
        } {
            approved: true,
            added-at: burn-block-height,
        })
        (increment-guardian-count user)
        (ok true)
    )
)

(define-public (remove-guardian (guardian principal))
    (let ((user tx-sender))
        (asserts! (is-guardian user guardian) ERR_NOT_GUARDIAN)
        (map-delete user-guardians {
            user: user,
            guardian: guardian,
        })
        (decrement-guardian-count user)
        (ok true)
    )
)

(define-public (initiate-recovery
        (user principal)
        (new-owner principal)
    )
    (let (
            (guardian tx-sender)
            (total-guardians (get-guardian-count user))
            (required-votes (/ (+ total-guardians u1) u2))
        )
        (asserts! (is-guardian user guardian) ERR_NOT_GUARDIAN)
        (asserts! (>= total-guardians (var-get min-guardians))
            ERR_INSUFFICIENT_GUARDIANS
        )
        (map-set recovery-requests user {
            new-owner: new-owner,
            initiated-at: burn-block-height,
            votes: u1,
            executed: false,
            required-votes: required-votes,
        })
        (map-set recovery-votes {
            user: user,
            guardian: guardian,
        }
            true
        )
        (ok true)
    )
)

(define-public (vote-recovery (user principal))
    (let (
            (guardian tx-sender)
            (recovery (unwrap! (map-get? recovery-requests user) ERR_RECOVERY_NOT_INITIATED))
            (expiry (+ (get initiated-at recovery) (var-get recovery-period-blocks)))
        )
        (asserts! (is-guardian user guardian) ERR_NOT_GUARDIAN)
        (asserts! (<= burn-block-height expiry) ERR_RECOVERY_EXPIRED)
        (asserts! (not (get executed recovery)) ERR_RECOVERY_NOT_INITIATED)
        (asserts!
            (is-none (map-get? recovery-votes {
                user: user,
                guardian: guardian,
            }))
            ERR_ALREADY_VOTED
        )
        (let ((new-votes (+ (get votes recovery) u1)))
            (map-set recovery-requests user (merge recovery { votes: new-votes }))
            (map-set recovery-votes {
                user: user,
                guardian: guardian,
            }
                true
            )
            (ok true)
        )
    )
)

(define-public (execute-recovery (user principal))
    (let (
            (recovery (unwrap! (map-get? recovery-requests user) ERR_RECOVERY_NOT_INITIATED))
            (expiry (+ (get initiated-at recovery) (var-get recovery-period-blocks)))
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
        )
        (asserts! (<= burn-block-height expiry) ERR_RECOVERY_EXPIRED)
        (asserts! (not (get executed recovery)) ERR_RECOVERY_NOT_INITIATED)
        (asserts! (>= (get votes recovery) (get required-votes recovery))
            ERR_INSUFFICIENT_GUARDIANS
        )
        (map-set user-profiles (get new-owner recovery) profile)
        (map-delete user-profiles user)
        (map-set recovery-requests user (merge recovery { executed: true }))
        (ok true)
    )
)

(define-read-only (get-recovery-status (user principal))
    (ok (map-get? recovery-requests user))
)

(define-read-only (get-user-guardians (user principal))
    (ok (get-guardian-count user))
)

(define-public (update-min-guardians (new-min uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set min-guardians new-min)
        (ok true)
    )
)

(define-public (update-recovery-period (new-period uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set recovery-period-blocks new-period)
        (ok true)
    )
)
